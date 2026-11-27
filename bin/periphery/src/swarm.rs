//! The Docker Swarm secret driver of this Periphery.
//!
//! Docker Swarm can get the value of a secret from a secret driver
//! at the time when a task starts. The driver is a plugin of the
//! container engine. With `swarm_secret_driver`, Periphery is such
//! a plugin: the files of its mounts are the values of the secrets.
//! Swarm sends a value only to the node of the task that uses the
//! secret.
//!
//! The engine finds a plugin through a socket with the name of the
//! plugin in its plugin directory (`swarm_plugin_directory`). The
//! engine sends HTTP requests with a JSON body to this socket:
//!
//! * `POST /Plugin.Activate`: the plugin tells the engine that it
//!   is a secret driver (`secretprovider`).
//! * `POST /SecretProvider.GetSecret`: the engine of the manager
//!   that is the leader sends this request to get the value of one
//!   secret for one task. The response contains the value, or an
//!   error.
//!
//! A secret gives its file in the label [FILE_LABEL]: the path of a
//! file that a mount of this Periphery writes. A relative path
//! starts at the mount root. Only the files of tmpfs mounts and of
//! environment mounts are available. The internal files that the
//! sync keeps in a mount are not available.
//!
//! Swarm does not accept an empty value, or a value of more than
//! [MAX_SECRET_SIZE] bytes. The driver gives an error for such a
//! file. Each response is for one task only (`DoNotReuse`). As a
//! result, a task that starts after a change gets the new contents.
//! A `service=` change hook restarts the tasks after a change.
//!
//! The driver gives a file only from a mount that completed a sync
//! after this Periphery started. The server accepts no connection
//! after the shutdown starts. The driver rejects the requests that
//! it has at that time, because the mounts clear their files in the
//! shutdown.
//!
//! One driver gives the secrets of many services. Because of this,
//! a mount that Core rejects stops only the secrets of that mount:
//! the driver rejects them and gives the cause. The ready marker
//! does not wait for such a mount (refer to [crate::ready]), and
//! the Periphery task stays healthy for the other mounts.

use std::{
  collections::HashMap,
  fs::File,
  future::Future,
  io,
  os::{
    fd::AsRawFd as _,
    unix::fs::{
      FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _,
      PermissionsExt as _,
    },
  },
  path::{Component, Path, PathBuf},
  sync::Arc,
  time::Duration,
};

use anyhow::Context as _;
use cicada_client::entities::config::periphery::PeripheryConfig;
use serde::Deserialize;
use tokio::{
  io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _,
  },
  net::UnixListener,
  sync::{OwnedSemaphorePermit, Semaphore},
  task::JoinHandle,
};
use zeroize::Zeroizing;

use crate::{
  config::periphery_config,
  filesystem::{
    safe::{self, FileRead},
    target::{self, Target},
  },
  mount::MountOf,
};

/// The label of a Swarm secret that gives the path of its file.
pub const FILE_LABEL: &str = "cicada.file";

/// The largest value that Swarm accepts for a secret, in bytes.
/// Swarm rejects a value of `500 * 1024` bytes or more.
pub const MAX_SECRET_SIZE: u64 = 500 * 1024 - 1;

/// The longest name of a driver, in characters.
const MAX_NAME_LEN: usize = 64;

/// The largest head of a request that the server reads, in bytes.
const HEAD_LIMIT: usize = 16 * 1024;

/// The largest body of a request that the server reads, in bytes.
/// The body of a `GetSecret` request contains the labels of the
/// secret and of the service.
const BODY_LIMIT: usize = 1024 * 1024;

/// The time limit for the read of one request, and the time limit
/// for the read of its file.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The time that the server waits for the engine to close a
/// connection after the response.
const LINGER: Duration = Duration::from_millis(500);

/// The maximum number of requests that the server has at the same
/// time. When the server has this number of requests, a new
/// connection stays in the queue of the socket until a request
/// completes. The server does not close such a connection, because
/// the engine then sends the request again without its body.
const REQUESTS: usize = 32;

/// The limits of a server. The tests use small values.
#[derive(Debug, Clone, Copy)]
struct Limits {
  /// Refer to [REQUEST_TIMEOUT].
  timeout: Duration,
  /// Refer to [REQUESTS].
  requests: usize,
}

/// The limits of the server of this Periphery.
const LIMITS: Limits = Limits {
  timeout: REQUEST_TIMEOUT,
  requests: REQUESTS,
};

/// The media type of the plugin protocol.
const MEDIA_TYPE: &str = "application/vnd.docker.plugins.v1+json";

/// Reads the file that the label of a secret gives. The result is
/// the contents of the file, or a message with the cause if the
/// driver rejects the file.
type Files =
  dyn Fn(&str) -> Result<Zeroizing<Vec<u8>>, String> + Send + Sync;

/// The secret driver that the configuration gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver {
  /// The name of the driver in the swarm.
  pub name: String,
  /// The socket that the container engine connects to.
  pub socket: PathBuf,
}

impl Driver {
  /// Gets the driver from `config`. The result is `None` when
  /// `swarm_secret_driver` is empty. A name that is not permitted
  /// is an error, and a plugin directory that is not an absolute
  /// path is an error.
  pub fn from_config(
    config: &PeripheryConfig,
  ) -> anyhow::Result<Option<Driver>> {
    let name = config.swarm_secret_driver.trim();
    if name.is_empty() {
      return Ok(None);
    }
    check_name(name)?;
    let directory = &config.swarm_plugin_directory;
    if !directory.is_absolute() {
      return Err(anyhow::anyhow!(
        "Invalid swarm_plugin_directory in periphery config: {directory:?} is not an absolute path"
      ));
    }
    Ok(Some(Driver {
      name: name.to_string(),
      socket: directory.join(format!("{name}.sock")),
    }))
  }

  /// Opens the socket and starts the server with the usual limits.
  /// The server gets the files from `files`, and stops when `stop`
  /// completes.
  fn start_with(
    self,
    files: Arc<Files>,
    stop: impl Future<Output = ()> + Send + 'static,
  ) -> anyhow::Result<Serving> {
    self.start_limited(files, stop, LIMITS)
  }

  /// [Driver::start_with], with the limits of the server.
  fn start_limited(
    self,
    files: Arc<Files>,
    stop: impl Future<Output = ()> + Send + 'static,
    limits: Limits,
  ) -> anyhow::Result<Serving> {
    let (listener, lock, inode) =
      bind(&self.socket).with_context(|| {
        format!(
          "Failed to open the socket of the Swarm secret driver {} at {:?}",
          self.name, self.socket
        )
      })?;
    info!(
      "[SWARM] Secret driver {} listens on {:?}",
      self.name, self.socket
    );
    let socket = self.socket.clone();
    let task = tokio::spawn(async move {
      serve(&listener, files, limits, stop).await;
      // The file goes before the listener closes: from then on a
      // connection finds no socket, never one nobody listens on.
      remove_socket(&socket, inode);
      drop(listener);
    });
    Ok(Serving {
      socket: self.socket,
      inode,
      task,
      _lock: lock,
    })
  }
}

/// Makes sure that `name` can be the name of a driver: ASCII
/// letters, digits, `-`, `_`, and `.`, with a letter or a digit as
/// the first character, and [MAX_NAME_LEN] characters at most. The
/// name is a part of the file name of the socket.
fn check_name(name: &str) -> anyhow::Result<()> {
  let permitted = name.len() <= MAX_NAME_LEN
    && name
      .chars()
      .next()
      .is_some_and(|c| c.is_ascii_alphanumeric())
    && name.chars().all(|c| {
      c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
    });
  if permitted {
    Ok(())
  } else {
    Err(anyhow::anyhow!(
      "Invalid swarm_secret_driver in periphery config: '{name}' | a name has ASCII letters, digits, '-', '_' and '.', starts with a letter or a digit, and has {MAX_NAME_LEN} characters at most"
    ))
  }
}

/// A driver with a server that is in operation. When this value
/// drops, the server stops and removes its socket, and the lock of
/// the driver name is free.
pub struct Serving {
  socket: PathBuf,
  inode: (u64, u64),
  task: JoinHandle<()>,
  /// The lock of the driver name ([lock_name]).
  _lock: File,
}

impl Drop for Serving {
  fn drop(&mut self) {
    self.task.abort();
    remove_socket(&self.socket, self.inode);
  }
}

/// Tells if the configuration makes this Periphery a Swarm secret
/// driver (`swarm_secret_driver`).
pub fn is_driver() -> bool {
  !periphery_config().swarm_secret_driver.trim().is_empty()
}

/// Starts the secret driver of this Periphery, if the configuration
/// has one. The server reads the files of the mounts, and stops
/// when the shutdown of the process starts.
pub fn start() -> anyhow::Result<Option<Serving>> {
  let Some(driver) = Driver::from_config(periphery_config())? else {
    return Ok(None);
  };
  driver
    .start_with(Arc::new(mount_file), async {
      crate::device::SHUTDOWN.triggered().await
    })
    .map(Some)
}

/// Opens the socket at `socket` for the server. The result is the
/// listener, the lock of the driver name, and the device and inode
/// numbers of the socket.
///
/// A socket file can be there from a Periphery that stopped without
/// a clean shutdown. This function removes such a file: with the
/// lock of the name, no Periphery listens on it.
fn bind(
  socket: &Path,
) -> anyhow::Result<(UnixListener, File, (u64, u64))> {
  let directory = socket.parent().unwrap_or(Path::new("/"));
  if !directory.is_dir() {
    return Err(anyhow::anyhow!(
      "the plugin directory {directory:?} is not there | in a container, mount the plugin directory of the node at this path"
    ));
  }
  let lock = lock_name(socket)?;
  match std::fs::symlink_metadata(socket) {
    Ok(metadata) if metadata.file_type().is_socket() => {
      std::fs::remove_file(socket)
        .context("Failed to remove the socket of a previous run")?;
    }
    Ok(_) => {
      return Err(anyhow::anyhow!(
        "the file there is not a socket | Periphery does not replace it"
      ));
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => {
      return Err(e).context("Failed to look at the socket path");
    }
  }
  let listener = UnixListener::bind(socket)?;
  // The directory is the engine's and usually root's alone. The
  // socket hands out the files of the mounts, so it is the owner's
  // too.
  let made = std::fs::set_permissions(
    socket,
    std::fs::Permissions::from_mode(0o600),
  )
  .context("Failed to set the mode of the socket")
  .and_then(|()| {
    std::fs::symlink_metadata(socket)
      .context("Failed to look at the socket")
  });
  match made {
    Ok(metadata) => {
      Ok((listener, lock, (metadata.dev(), metadata.ino())))
    }
    Err(e) => {
      // Not left behind for the engine to find.
      drop(listener);
      let _ = std::fs::remove_file(socket);
      Err(e)
    }
  }
}

/// Gets the lock of a driver name: an exclusive lock on the file
/// `<socket>.lock`. The process has the lock while it has the file
/// open. Only one Periphery on a node can have a driver name,
/// because the engine gets the files of only one socket. The engine
/// does not use a file in its plugin directory that is not a
/// socket.
fn lock_name(socket: &Path) -> anyhow::Result<File> {
  let mut path = socket.as_os_str().to_owned();
  path.push(".lock");
  let lock = std::fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(false)
    .mode(0o600)
    .open(&path)
    .with_context(|| {
      format!("Failed to open the lock file {path:?}")
    })?;
  let locked = unsafe {
    libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
  };
  if locked == 0 {
    return Ok(lock);
  }
  let error = io::Error::last_os_error();
  Err(if error.kind() == io::ErrorKind::WouldBlock {
    anyhow::anyhow!(
      "a different Periphery on this node has this driver name | give each Periphery on a node a different swarm_secret_driver"
    )
  } else {
    anyhow::Error::from(error)
      .context(format!("Failed to lock the file {path:?}"))
  })
}

/// Removes the socket at `socket`, if it is the socket that this
/// process made (`inode`: its device and inode numbers). A
/// Periphery that started subsequently can have a new socket at the
/// same path.
fn remove_socket(socket: &Path, inode: (u64, u64)) {
  let Ok(metadata) = std::fs::symlink_metadata(socket) else {
    return;
  };
  if (metadata.dev(), metadata.ino()) != inode {
    return;
  }
  match std::fs::remove_file(socket) {
    Ok(()) => info!("[SWARM] Removed the socket {socket:?}"),
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => {
      warn!("[SWARM] Failed to remove the socket {socket:?} | {e}")
    }
  }
}

/// Accepts the connections of `listener` until `stop` completes.
/// Each connection has one request and one response. The server
/// accepts a connection only when the number of requests is below
/// the limit.
async fn serve(
  listener: &UnixListener,
  files: Arc<Files>,
  limits: Limits,
  stop: impl Future<Output = ()>,
) {
  let requests = Arc::new(Semaphore::new(limits.requests));
  tokio::pin!(stop);
  loop {
    let permit = tokio::select! {
      _ = &mut stop => break,
      permit = requests.clone().acquire_owned() => match permit {
        Ok(permit) => Arc::new(permit),
        // The semaphore is never closed.
        Err(_) => break,
      },
    };
    let stream = tokio::select! {
      _ = &mut stop => break,
      accepted = listener.accept() => match accepted {
        Ok((stream, _)) => stream,
        Err(e) => {
          warn!("[SWARM] Failed to accept a connection | {e}");
          tokio::time::sleep(Duration::from_millis(100)).await;
          continue;
        }
      },
    };
    tokio::spawn(handle(
      stream,
      files.clone(),
      limits.timeout,
      permit,
    ));
  }
}

/// A request of the engine.
#[derive(Debug, PartialEq, Eq)]
struct Request {
  method: String,
  /// The path, with the query if there is one.
  path: String,
  body: Vec<u8>,
}

/// Reads one request from `stream`, sends the response, and closes
/// the connection. `permit` counts the request in the limit of the
/// server ([REQUESTS]).
///
/// The server sends a response also when the read of the file is
/// too slow. If a connection closes without a response, the engine
/// sends the request again without its body.
async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
  mut stream: S,
  files: Arc<Files>,
  timeout: Duration,
  permit: Arc<OwnedSemaphorePermit>,
) {
  let request = match tokio::time::timeout(
    timeout,
    read_request(&mut stream),
  )
  .await
  {
    Ok(Ok(Some(request))) => request,
    // Closed without a request.
    Ok(Ok(None)) => return,
    Ok(Err((status, why))) => {
      debug!("[SWARM] Refused a request | {status}: {why}");
      finish(&mut stream, status, &error_body(&why)).await;
      return;
    }
    Err(_) => {
      debug!(
        "[SWARM] No full request in {timeout:?}, closing the connection"
      );
      return;
    }
  };
  let (status, body) = match tokio::time::timeout(
    timeout,
    answer(request, files, permit),
  )
  .await
  {
    Ok(response) => response,
    Err(_) => {
      let why =
        format!("the driver did not read the file in {timeout:?}");
      warn!("[SWARM] A request is refused | {why}");
      (200, error_body(&why))
    }
  };
  finish(&mut stream, status, &body).await;
}

/// Sends a response ([respond]). Then the function reads the bytes
/// that the engine sends until the engine closes the connection,
/// for the time [LINGER] at most. If the server closes a connection
/// before it reads all the bytes, the engine possibly does not get
/// the response.
async fn finish<S: AsyncRead + AsyncWrite + Unpin>(
  stream: &mut S,
  status: u16,
  body: &[u8],
) {
  if let Err(e) = respond(stream, status, body).await {
    debug!("[SWARM] Failed to send a response | {e}");
    return;
  }
  let _ = tokio::time::timeout(LINGER, async {
    let mut rest = [0u8; 4096];
    let mut read = 0;
    while read <= BODY_LIMIT {
      match stream.read(&mut rest).await {
        Ok(0) | Err(_) => break,
        Ok(more) => read += more,
      }
    }
  })
  .await;
}

/// Reads the head and the body of one HTTP/1.1 request. The result
/// is `None` if the connection closed before a byte came. An error
/// is the status and the message of the response.
///
/// The engine sends each body with its length. The server does not
/// read a body in chunks.
async fn read_request<S: AsyncRead + Unpin>(
  stream: &mut S,
) -> Result<Option<Request>, (u16, String)> {
  let io_error =
    |e: io::Error| (400, format!("failed to read the request: {e}"));
  let mut buffer = Vec::with_capacity(1024);
  let head_end = loop {
    if let Some(end) =
      buffer.windows(4).position(|window| window == b"\r\n\r\n")
    {
      break end + 4;
    }
    if buffer.len() > HEAD_LIMIT {
      return Err((
        431,
        format!(
          "the head of the request is larger than {HEAD_LIMIT} bytes"
        ),
      ));
    }
    let mut chunk = [0u8; 1024];
    let read = stream.read(&mut chunk).await.map_err(io_error)?;
    if read == 0 {
      return if buffer.is_empty() {
        Ok(None)
      } else {
        Err((400, "the request stopped in its head".to_string()))
      };
    }
    buffer.extend_from_slice(&chunk[..read]);
  };
  let malformed =
    |what: &str| (400, format!("the request has {what}"));
  let head = std::str::from_utf8(&buffer[..head_end])
    .map_err(|_| malformed("a head that is not UTF-8"))?;
  let mut lines = head.split("\r\n");
  let mut request_line = lines.next().unwrap_or_default().split(' ');
  let (Some(method), Some(path), Some(version), None) = (
    request_line.next(),
    request_line.next(),
    request_line.next(),
    request_line.next(),
  ) else {
    return Err(malformed("no valid request line"));
  };
  if !version.starts_with("HTTP/1.") {
    return Err(malformed("a version that is not HTTP/1"));
  }
  let mut length = 0usize;
  for line in lines.filter(|line| !line.is_empty()) {
    let Some((name, value)) = line.split_once(':') else {
      return Err(malformed("a header line without a name"));
    };
    match name.trim().to_ascii_lowercase().as_str() {
      "content-length" => {
        length = value.trim().parse().map_err(|_| {
          malformed("a Content-Length that is not a number")
        })?;
      }
      "transfer-encoding" => {
        return Err((
          501,
          "the server reads a body only with its Content-Length"
            .to_string(),
        ));
      }
      _ => {}
    }
  }
  if length > BODY_LIMIT {
    return Err((
      413,
      format!(
        "the body of the request is larger than {BODY_LIMIT} bytes"
      ),
    ));
  }
  let (method, path) = (method.to_string(), path.to_string());
  let mut body = buffer.split_off(head_end);
  while body.len() < length {
    let mut chunk = [0u8; 4096];
    let read = stream.read(&mut chunk).await.map_err(io_error)?;
    if read == 0 {
      return Err((
        400,
        "the request stopped in its body".to_string(),
      ));
    }
    body.extend_from_slice(&chunk[..read]);
  }
  body.truncate(length);
  Ok(Some(Request { method, path, body }))
}

/// Sends a response with `status` and the JSON `body`, and closes
/// the connection for writes.
async fn respond<S: AsyncWrite + Unpin>(
  stream: &mut S,
  status: u16,
  body: &[u8],
) -> io::Result<()> {
  let reason = match status {
    200 => "OK",
    400 => "Bad Request",
    404 => "Not Found",
    405 => "Method Not Allowed",
    413 => "Content Too Large",
    431 => "Request Header Fields Too Large",
    501 => "Not Implemented",
    _ => "Internal Server Error",
  };
  let head = format!(
    "HTTP/1.1 {status} {reason}\r\nContent-Type: {MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    body.len()
  );
  stream.write_all(head.as_bytes()).await?;
  stream.write_all(body).await?;
  stream.shutdown().await
}

/// The body of a response that gives an error: the engine reads
/// the field `Err`.
fn error_body(why: &str) -> Zeroizing<Vec<u8>> {
  Zeroizing::new(
    serde_json::json!({ "Err": why }).to_string().into_bytes(),
  )
}

/// The body of a response that gives the value of a secret, in
/// base64 because the engine reads a byte string in this encoding.
/// `DoNotReuse` tells Swarm that the value is for one task only.
/// Each buffer has its full capacity when the function makes it,
/// and `Zeroizing` erases a buffer when it drops.
fn value_body(data: &[u8]) -> Zeroizing<Vec<u8>> {
  const START: &[u8] = br#"{"Value":""#;
  const END: &[u8] = br#"","DoNotReuse":true}"#;
  let encoded = Zeroizing::new(data_encoding::BASE64.encode(data));
  let mut body = Zeroizing::new(Vec::with_capacity(
    START.len() + encoded.len() + END.len(),
  ));
  body.extend_from_slice(START);
  body.extend_from_slice(encoded.as_bytes());
  body.extend_from_slice(END);
  body
}

/// Makes the response to a request: its status and its body.
async fn answer(
  request: Request,
  files: Arc<Files>,
  permit: Arc<OwnedSemaphorePermit>,
) -> (u16, Zeroizing<Vec<u8>>) {
  if request.method != "POST" {
    return (405, error_body("the plugin protocol uses POST"));
  }
  let path = request.path.split('?').next().unwrap_or_default();
  match path {
    "/Plugin.Activate" => (
      200,
      Zeroizing::new(
        br#"{"Implements":["secretprovider"]}"#.to_vec(),
      ),
    ),
    "/SecretProvider.GetSecret" => {
      get_secret(&request.body, files, permit).await
    }
    _ => (
      404,
      error_body(&format!("{path} is not a call of a secret driver")),
    ),
  }
}

/// The body of a `GetSecret` request: the fields that the driver
/// uses. The engine does not send a field that is empty.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GetSecret {
  #[serde(rename = "SecretName")]
  secret: String,
  #[serde(rename = "SecretLabels")]
  labels: Option<HashMap<String, String>>,
  #[serde(rename = "ServiceName")]
  service: String,
  #[serde(rename = "TaskName")]
  task: String,
  #[serde(rename = "NodeID")]
  node: String,
}

impl GetSecret {
  /// The task that gets the secret, for the log.
  fn task(&self) -> String {
    let or_unknown = |text: &str| {
      if text.is_empty() { "?" } else { text }.to_string()
    };
    format!(
      "task {} of service {} on node {}",
      or_unknown(&self.task),
      or_unknown(&self.service),
      or_unknown(&self.node)
    )
  }
}

/// Makes the response to a `GetSecret` request: the contents of
/// the file that the label [FILE_LABEL] of the secret gives. If the
/// driver rejects the secret, the response has the status 200 and
/// the field `Err`. Swarm then sends the task to its node without
/// the secret, the task does not start, and Swarm tries again.
///
/// The read of the file keeps `permit` until it completes, also
/// when the request does not wait for it.
async fn get_secret(
  body: &[u8],
  files: Arc<Files>,
  permit: Arc<OwnedSemaphorePermit>,
) -> (u16, Zeroizing<Vec<u8>>) {
  if body.is_empty() {
    // What the engine's client sends when it tries a request
    // again: its first attempt used the body up.
    warn!(
      "[SWARM] A GetSecret request has no body | the engine sends one when it tries a request again after a connection that closed"
    );
    return (400, error_body("the request has no body"));
  }
  let request = match serde_json::from_slice::<GetSecret>(body) {
    Ok(request) => request,
    Err(e) => {
      warn!("[SWARM] A GetSecret request is not valid JSON | {e}");
      return (
        400,
        error_body(&format!("the request is not valid: {e}")),
      );
    }
  };
  let secret = &request.secret;
  let refuse = |why: String| {
    warn!(
      "[SWARM] Secret {secret} refused to {} | {why}",
      request.task()
    );
    (200, error_body(&why))
  };
  let Some(file) = request
    .labels
    .as_ref()
    .and_then(|labels| labels.get(FILE_LABEL))
    .map(|file| file.trim())
    .filter(|file| !file.is_empty())
  else {
    return refuse(format!(
      "the secret has no label {FILE_LABEL}, which gives the path of its file"
    ));
  };
  let read = {
    let (files, file) = (files.clone(), file.to_string());
    tokio::task::spawn_blocking(move || {
      let _permit = permit;
      files(&file)
    })
    .await
  };
  match read {
    Ok(Ok(data)) => {
      info!(
        "[SWARM] Secret {secret} given to {} | file {file:?}, {} bytes",
        request.task(),
        data.len()
      );
      (200, value_body(&data))
    }
    Ok(Err(why)) => refuse(why),
    Err(e) => refuse(format!("the read of {file:?} failed: {e}")),
  }
}

/// Gets the full path of the file that `label` gives. A relative
/// path starts at `root`, the mount root. The path can only go
/// down, and it cannot give an internal file of the sync
/// ([internal]).
fn file_path(label: &str, root: &Path) -> Result<PathBuf, String> {
  let given = Path::new(label);
  let mut components = given.components().peekable();
  if matches!(components.peek(), Some(Component::RootDir)) {
    components.next();
  }
  for component in components {
    match component {
      Component::Normal(name)
        if internal(&name.to_string_lossy()) =>
      {
        return Err(format!(
          "{label:?} is a file that Periphery keeps for its own use"
        ));
      }
      Component::Normal(_) => {}
      _ => {
        return Err(format!(
          "{label:?} is not a plain path: no '.' or '..' components"
        ));
      }
    }
  }
  if given.file_name().is_none() {
    return Err(format!("{label:?} gives no file"));
  }
  Ok(if given.is_absolute() {
    given.to_path_buf()
  } else {
    root.join(given)
  })
}

/// Tells if `name` is one of the names that the sync and the
/// markers use in a mount: `.cicada-base`, `.<file>.cicada-sync`,
/// `.cicada-move-<n>`, `.<file>.cicada-revoked`, `.cicada-ready`.
fn internal(name: &str) -> bool {
  name.starts_with('.') && name.contains(".cicada-")
}

/// Reads the file that `label` gives from the mounts of this
/// Periphery. The driver gives a file only from a mount that
/// completed a sync after this Periphery started, and not after the
/// shutdown starts. The driver gives no file from a mount that Core
/// rejects.
fn mount_file(label: &str) -> Result<Zeroizing<Vec<u8>>, String> {
  if crate::should_shutdown() {
    return Err("this Periphery is in its shutdown".to_string());
  }
  let root = &periphery_config().default_mount_root;
  let path = file_path(label, root)?;
  checked_read(
    &path,
    crate::mount::mount_of,
    |mountpoint| read_in(&path, mountpoint, root),
    |found| {
      no_file(
        found,
        &path,
        &crate::config::unlisted_filesystem_specs(),
      )
    },
  )
}

/// Reads the file at `path` with `read`, if the mount of the path
/// gives files (`mount_of`). `read` gets the mountpoint of that
/// mount. If the mount gives no files, the result is the message
/// that `refuse` makes.
///
/// The function finds the mount again after the read. Core can
/// reject a mount while the read operates, and the mount then
/// clears its files. The state of the mount after the read tells if
/// the driver gives the contents.
fn checked_read(
  path: &Path,
  mount_of: impl Fn(&Path) -> MountOf,
  read: impl FnOnce(&Path) -> Result<Zeroizing<Vec<u8>>, String>,
  refuse: impl Fn(MountOf) -> String,
) -> Result<Zeroizing<Vec<u8>>, String> {
  let mountpoint = match mount_of(path) {
    MountOf::Files { mountpoint, .. } => mountpoint,
    found => return Err(refuse(found)),
  };
  let contents = read(mountpoint);
  match mount_of(path) {
    MountOf::Files { .. } => contents,
    found => Err(refuse(found)),
  }
}

/// Makes the message for a path that has no file to give: `found`
/// is the result of the search for its mount, which is not
/// [MountOf::Files]. `unlisted` gives the filesystem mount specs
/// with a filesystem that Core did not list when Periphery started.
/// Such a spec has no mount, and the message for a path in no mount
/// tells these specs.
fn no_file(
  found: MountOf,
  path: &Path,
  unlisted: &[String],
) -> String {
  match found {
    MountOf::Rejected(mount, why) => {
      format!("Core refuses {mount}, and {path:?} is in it | {why}")
    }
    MountOf::NotSynced(mount, None) => format!(
      "{mount} did not complete its first sync, and {path:?} is in it"
    ),
    MountOf::NotSynced(mount, Some(why)) => format!(
      "{mount} did not complete its first sync, and {path:?} is in it | {why}"
    ),
    MountOf::NoFiles(mount) => format!(
      "{mount} writes no files on this device, and {path:?} is in it"
    ),
    MountOf::NoMount if unlisted.is_empty() => {
      format!("no mount of this Periphery writes {path:?}")
    }
    MountOf::NoMount => {
      let (filesystems, specs) = if unlisted.len() == 1 {
        ("the filesystem", "the mount spec")
      } else {
        ("the filesystems", "the mount specs")
      };
      let unlisted = unlisted
        .iter()
        .map(|spec| format!("'{spec}'"))
        .collect::<Vec<_>>()
        .join(", ");
      format!(
        "no mount of this Periphery writes {path:?} | Core did not list {filesystems} of {specs} {unlisted} when this Periphery started (not granted, or not there), and a filesystem that comes later needs a restart of Periphery"
      )
    }
    MountOf::NotStarted => {
      "the mounts of this Periphery did not start".to_string()
    }
    MountOf::Files { label, .. } => {
      format!("{label} gave no file at {path:?}")
    }
  }
}

/// Reads the file at `path` of the mount at `mountpoint`, with the
/// mount root `root`. The path is the mountpoint (an environment
/// file) or is below it. The read does not follow a symbolic link,
/// and does not see a file while the sync rewrites it
/// ([safe::read_file_whole]).
fn read_in(
  path: &Path,
  mountpoint: &Path,
  root: &Path,
) -> Result<Zeroizing<Vec<u8>>, String> {
  let absent = || format!("there is no file at {path:?}");
  let target = match Target::resolve(mountpoint, root) {
    Ok(target) => target,
    Err(e) if target::missing(&e) => return Err(absent()),
    Err(e) => {
      return Err(format!("failed to reach {mountpoint:?}: {e:#}"));
    }
  };
  let below = path.strip_prefix(mountpoint).map_err(|_| {
    format!("{path:?} is not in the mount at {mountpoint:?}")
  })?;
  let read = if below.as_os_str().is_empty() {
    safe::read_file_whole(
      &target.parent,
      Path::new(&target.name),
      MAX_SECRET_SIZE,
    )
  } else {
    match target.open_dir() {
      Ok(directory) => {
        safe::read_file_whole(&directory, below, MAX_SECRET_SIZE)
      }
      Err(e) if safe::is_absent(&e) => return Err(absent()),
      Err(e) => {
        return Err(format!("failed to open {mountpoint:?}: {e}"));
      }
    }
  };
  match read {
    Ok(Some(FileRead::Read { data, .. })) => {
      if data.is_empty() {
        Err(format!(
          "{path:?} is empty, and Swarm accepts no empty secret"
        ))
      } else {
        Ok(data)
      }
    }
    Ok(Some(FileRead::TooLarge { size, .. })) => Err(format!(
      "{path:?} has {size} bytes, and Swarm accepts less than {} bytes",
      MAX_SECRET_SIZE + 1
    )),
    Ok(Some(FileRead::Linked { .. })) => Err(format!(
      "{path:?} has other hard links, and is not a file of the mount"
    )),
    Ok(None) => Err(absent()),
    Err(e) => Err(format!("{e:#}")),
  }
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use tokio::net::UnixStream;

  use super::*;

  fn config(name: &str, directory: &str) -> PeripheryConfig {
    PeripheryConfig {
      swarm_secret_driver: name.to_string(),
      swarm_plugin_directory: PathBuf::from(directory),
      ..Default::default()
    }
  }

  /// The driver is off without a name. A name gives the socket in
  /// the plugin directory, and a name that cannot be a file name is
  /// an error at startup.
  #[test]
  fn the_name_gives_the_socket() {
    assert_eq!(
      Driver::from_config(&PeripheryConfig::default()).unwrap(),
      None
    );
    assert_eq!(
      Driver::from_config(&config("  ", "/run/docker/plugins"))
        .unwrap(),
      None
    );
    assert_eq!(
      Driver::from_config(&config(
        "cicada-app",
        "/run/docker/plugins"
      ))
      .unwrap(),
      Some(Driver {
        name: "cicada-app".to_string(),
        socket: PathBuf::from("/run/docker/plugins/cicada-app.sock"),
      })
    );
    for name in ["cicada", "Cicada_2.app", "0"] {
      assert!(check_name(name).is_ok(), "{name}");
    }
    for name in [
      "../cicada",
      "a/b",
      ".hidden",
      "-flag",
      "with space",
      "ünï",
      &"a".repeat(MAX_NAME_LEN + 1),
    ] {
      let error =
        Driver::from_config(&config(name, "/run/docker/plugins"))
          .unwrap_err()
          .to_string();
      assert!(
        error.contains("swarm_secret_driver"),
        "{name}: {error}"
      );
    }
    let error = Driver::from_config(&config("cicada", "plugins"))
      .unwrap_err()
      .to_string();
    assert!(error.contains("swarm_plugin_directory"), "{error}");
  }

  /// A server on a socket in a directory of the test. The server
  /// stops when the value drops.
  fn serving(name: &str, files: Arc<Files>) -> (PathBuf, Serving) {
    let directory =
      crate::tests::util::temp_root(&format!("swarm-{name}"));
    let driver = Driver {
      name: "cicada".to_string(),
      socket: directory.join("cicada.sock"),
    };
    let serving =
      driver.start_with(files, std::future::pending()).unwrap();
    (directory, serving)
  }

  /// Sends `raw` to the socket and reads the response until the
  /// server closes the connection: the status, the head and the
  /// body.
  async fn send(socket: &Path, raw: &[u8]) -> (u16, String, String) {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(raw).await.unwrap();
    let mut answer = Vec::new();
    tokio::time::timeout(
      Duration::from_secs(10),
      stream.read_to_end(&mut answer),
    )
    .await
    .expect("the server did not answer")
    .unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_string(), body.to_string())
  }

  /// A `POST` with a JSON body, as the engine sends it.
  fn post(path: &str, body: &str) -> Vec<u8> {
    format!(
      "POST {path} HTTP/1.1\r\nHost: plugin\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: {}\r\nAccept: application/vnd.docker.plugins.v1.2+json\r\n\r\n{body}",
      body.len()
    )
    .into_bytes()
  }

  /// The request of the engine for a secret with these labels.
  fn get_secret_request(labels: serde_json::Value) -> Vec<u8> {
    post(
      "/SecretProvider.GetSecret",
      &serde_json::json!({
        "SecretName": "site_db_password",
        "SecretLabels": labels,
        "ServiceID": "0k57jf6a36zksl896yjj7tj5e",
        "ServiceName": "site_app",
        "TaskID": "yefqwbmuasa0ekmqv4hbgq5lf",
        "TaskName": "site_app.1.yefqwbmuasa0ekmqv4hbgq5lf",
        "TaskImage": "alpine:3",
        "NodeID": "6ls1fyc7gkozfnwsyrfn82ubs",
        "ServiceEndpointSpec": {},
      })
      .to_string(),
    )
  }

  fn no_files() -> Arc<Files> {
    Arc::new(|file: &str| Err(format!("no file {file}")))
  }

  /// The engine activates a plugin before its first request: the
  /// response tells the engine that the plugin is a secret driver.
  #[tokio::test]
  async fn the_engine_activates_the_driver() {
    let (directory, serving) = serving("activate", no_files());
    let (status, head, body) = send(
      &serving.socket,
      b"POST /Plugin.Activate HTTP/1.1\r\nHost: plugin\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "{head}");
    assert!(
      head.contains(&format!("Content-Type: {MEDIA_TYPE}")),
      "{head}"
    );
    assert!(head.contains("Connection: close"), "{head}");
    assert_eq!(
      serde_json::from_str::<serde_json::Value>(&body).unwrap(),
      serde_json::json!({ "Implements": ["secretprovider"] })
    );
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// The value of a secret is the contents of the file that its
  /// label gives, in base64, for one task only. Each request reads
  /// the file again.
  #[tokio::test]
  async fn a_secret_is_the_file_of_its_label() {
    static READS: AtomicUsize = AtomicUsize::new(0);
    let files: Arc<Files> = Arc::new(|file: &str| {
      assert_eq!(file, "app/prod/DB_PASSWORD");
      let read = READS.fetch_add(1, Ordering::SeqCst) + 1;
      Ok(Zeroizing::new(format!("pw{read}\n").into_bytes()))
    });
    let (directory, serving) = serving("value", files);
    let request = get_secret_request(serde_json::json!({
      "cicada.file": " app/prod/DB_PASSWORD ",
      "com.docker.stack.namespace": "site",
    }));
    for expected in ["pw1\n", "pw2\n"] {
      let (status, _, body) = send(&serving.socket, &request).await;
      assert_eq!(status, 200);
      assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
          "Value": data_encoding::BASE64.encode(expected.as_bytes()),
          "DoNotReuse": true,
        })
      );
    }
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// If the driver cannot give a secret, the response has `Err`
  /// and no value. The test uses a secret without the label, and a
  /// file that the driver rejects.
  #[tokio::test]
  async fn a_refusal_is_an_error_without_a_value() {
    let (directory, serving) = serving("refusal", no_files());
    for (labels, expected) in [
      (
        serde_json::json!({ "com.docker.stack.namespace": "site" }),
        "the secret has no label cicada.file, which gives the path of its file",
      ),
      (
        serde_json::json!({ "cicada.file": "  " }),
        "the secret has no label",
      ),
      (serde_json::Value::Null, "the secret has no label"),
      (serde_json::json!({ "cicada.file": "a/b" }), "no file a/b"),
    ] {
      let (status, _, body) =
        send(&serving.socket, &get_secret_request(labels)).await;
      assert_eq!(status, 200);
      let body: serde_json::Value =
        serde_json::from_str(&body).unwrap();
      assert!(
        body["Err"].as_str().unwrap().contains(expected),
        "{body}"
      );
      assert!(body.get("Value").is_none(), "{body}");
    }
    // The engine leaves out the fields which are empty.
    let (status, _, body) =
      send(&serving.socket, &post("/SecretProvider.GetSecret", "{}"))
        .await;
    assert_eq!(status, 200);
    assert!(body.contains("the secret has no label"), "{body}");
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// Requests that are not of the plugin protocol get an error
  /// status, with the cause in `Err`.
  #[tokio::test]
  async fn other_requests_get_an_error_status() {
    let (directory, serving) = serving("protocol", no_files());
    let large = format!(
      "POST /SecretProvider.GetSecret HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
      BODY_LIMIT + 1
    );
    let long_head = format!(
      "POST /Plugin.Activate HTTP/1.1\r\nX-Fill: {}\r\n\r\n",
      "a".repeat(HEAD_LIMIT + 1024)
    );
    for (raw, expected, why) in [
      (
        b"GET /Plugin.Activate HTTP/1.1\r\n\r\n".to_vec(),
        405,
        "uses POST",
      ),
      (post("/VolumeDriver.Create", "{}"), 404, "not a call of a secret driver"),
      (
        post("/SecretProvider.GetSecret", "{not json"),
        400,
        "not valid",
      ),
      (
        b"POST /SecretProvider.GetSecret HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
          .to_vec(),
        501,
        "Content-Length",
      ),
      (large.into_bytes(), 413, "larger than"),
      (long_head.into_bytes(), 431, "head of the request"),
      (b"nonsense\r\n\r\n".to_vec(), 400, "request line"),
      (
        b"POST /Plugin.Activate HTTP/2\r\n\r\n".to_vec(),
        400,
        "HTTP/1",
      ),
      (
        b"POST /Plugin.Activate HTTP/1.1\r\nContent-Length: many\r\n\r\n"
          .to_vec(),
        400,
        "Content-Length",
      ),
    ] {
      let (status, _, body) = send(&serving.socket, &raw).await;
      assert_eq!(status, expected, "{body}");
      let body: serde_json::Value = serde_json::from_str(&body).unwrap();
      assert!(body["Err"].as_str().unwrap().contains(why), "{body}");
    }
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// The server reads a body to its length, also when the body
  /// comes in more than one write after the head. Bytes after the
  /// body are not a part of the request.
  #[tokio::test]
  async fn a_body_is_read_to_its_length() {
    let (mut client, mut server) = tokio::io::duplex(64);
    let body = serde_json::json!({ "SecretName": "x".repeat(5000) })
      .to_string();
    let head = format!(
      "POST /SecretProvider.GetSecret?a=b HTTP/1.1\r\ncontent-length: {}\r\n\r\n",
      body.len()
    );
    let sent = format!("{head}{body}trailing");
    let writer = tokio::spawn(async move {
      for part in sent.as_bytes().chunks(7) {
        client.write_all(part).await.unwrap();
      }
      client
    });
    let request = read_request(&mut server).await.unwrap().unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/SecretProvider.GetSecret?a=b");
    assert_eq!(request.body, body.as_bytes());
    drop(writer.await.unwrap());

    // A connection which closes with no byte is no request, one
    // which closes in the head or in the body is an error.
    let (client, mut server) = tokio::io::duplex(64);
    drop(client);
    assert_eq!(read_request(&mut server).await, Ok(None));
    for cut in [
      "POST /Plugin.Act",
      "POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n{",
    ] {
      let (mut client, mut server) = tokio::io::duplex(64);
      client.write_all(cut.as_bytes()).await.unwrap();
      drop(client);
      let (status, why) =
        read_request(&mut server).await.unwrap_err();
      assert_eq!(status, 400);
      assert!(why.contains("stopped"), "{why}");
    }
  }

  /// A label gives a path below the mount root, or an absolute
  /// path. The driver rejects a path that goes up, and an internal
  /// file of the sync.
  #[test]
  fn a_label_gives_a_plain_path() {
    let root = Path::new("/run/cicada");
    let path = |label: &str| file_path(label, root);
    assert_eq!(
      path("app/prod/DB_PASSWORD"),
      Ok(PathBuf::from("/run/cicada/app/prod/DB_PASSWORD"))
    );
    assert_eq!(
      path("app/prod/.env"),
      Ok(PathBuf::from("/run/cicada/app/prod/.env"))
    );
    assert_eq!(
      path("/etc/app/config.yaml"),
      Ok(PathBuf::from("/etc/app/config.yaml"))
    );
    for label in
      ["../etc/shadow", "app/../../etc/shadow", "/run/cicada/../x"]
    {
      assert!(
        path(label).unwrap_err().contains("plain path"),
        "{label}"
      );
    }
    for label in [
      "app-config/.cicada-base",
      "app-config/.config.yaml.cicada-base",
      "app/prod/.DB_PASSWORD.cicada-sync",
      "app-config/.cicada-move-1/config.yaml",
      "app/prod/..env.cicada-revoked",
      ".cicada-ready",
      "/run/cicada/.cicada-refused",
    ] {
      assert!(
        path(label).unwrap_err().contains("own use"),
        "{label}"
      );
    }
    for label in ["", "/", "app/.."] {
      assert!(path(label).is_err(), "{label}");
    }
  }

  /// The driver gives the cause when a path has no file to give.
  /// For a mount that Core rejects, the message has the cause from
  /// the mount. For a path in no mount, the message tells the
  /// filesystems that Core did not list when Periphery started.
  #[test]
  fn a_path_without_a_file_gives_the_cause() {
    let path = Path::new("/run/cicada/billing/API_KEY");
    let message = |found: MountOf, unlisted: &[&str]| -> String {
      let unlisted = unlisted
        .iter()
        .map(|spec| spec.to_string())
        .collect::<Vec<_>>();
      no_file(found, path, &unlisted)
    };
    assert_eq!(
      message(
        MountOf::Rejected(
          "secret directory billing".to_string(),
          "[ENV] Secret directory billing: Core refuses what the mount delivers (not granted, or gone) | 403".to_string(),
        ),
        &["conf"],
      ),
      "Core refuses secret directory billing, and \"/run/cicada/billing/API_KEY\" is in it | [ENV] Secret directory billing: Core refuses what the mount delivers (not granted, or gone) | 403"
    );
    assert_eq!(
      message(
        MountOf::NotSynced(
          "secret directory billing".to_string(),
          None
        ),
        &[]
      ),
      "secret directory billing did not complete its first sync, and \"/run/cicada/billing/API_KEY\" is in it"
    );
    assert_eq!(
      message(
        MountOf::NotSynced(
          "secret directory billing".to_string(),
          Some(
            "Failed to mount secret directory billing | 409 Conflict"
              .to_string()
          )
        ),
        &[]
      ),
      "secret directory billing did not complete its first sync, and \"/run/cicada/billing/API_KEY\" is in it | Failed to mount secret directory billing | 409 Conflict"
    );
    assert_eq!(
      message(MountOf::NoFiles("filesystem served".to_string()), &[]),
      "filesystem served writes no files on this device, and \"/run/cicada/billing/API_KEY\" is in it"
    );
    assert_eq!(
      message(MountOf::NotStarted, &["conf"]),
      "the mounts of this Periphery did not start"
    );
    // A path in no mount: possibly a path in the mount of a
    // filesystem that Core did not list.
    assert_eq!(
      message(MountOf::NoMount, &[]),
      "no mount of this Periphery writes \"/run/cicada/billing/API_KEY\""
    );
    assert_eq!(
      message(MountOf::NoMount, &["billing-config"]),
      "no mount of this Periphery writes \"/run/cicada/billing/API_KEY\" | Core did not list the filesystem of the mount spec 'billing-config' when this Periphery started (not granted, or not there), and a filesystem that comes later needs a restart of Periphery"
    );
    assert_eq!(
      message(MountOf::NoMount, &["billing-config", "conf|uid=1000"]),
      "no mount of this Periphery writes \"/run/cicada/billing/API_KEY\" | Core did not list the filesystems of the mount specs 'billing-config', 'conf|uid=1000' when this Periphery started (not granted, or not there), and a filesystem that comes later needs a restart of Periphery"
    );
  }

  /// The driver gives the contents of a file only if the mount
  /// gives files before the read and after the read. If Core
  /// rejects the mount while the read operates, the driver gives
  /// the cause, and not the contents.
  #[test]
  fn the_state_of_the_mount_after_the_read_decides() {
    let path = Path::new("/run/cicada/billing/API_KEY");
    let files = || MountOf::Files {
      label: "secret directory billing".to_string(),
      mountpoint: Path::new("/run/cicada/billing"),
    };
    let rejected = || {
      MountOf::Rejected(
        "secret directory billing".to_string(),
        "not granted".to_string(),
      )
    };
    let refuse = |found: MountOf| format!("{found:?}");
    let key = || Ok(Zeroizing::new(b"key1".to_vec()));

    // The mount gives files before the read and after the read.
    let reads = std::cell::Cell::new(0);
    let read = checked_read(
      path,
      |_| files(),
      |mountpoint| {
        reads.set(reads.get() + 1);
        assert_eq!(mountpoint, Path::new("/run/cicada/billing"));
        key()
      },
      refuse,
    );
    assert_eq!(read.unwrap().as_slice(), b"key1");
    assert_eq!(reads.get(), 1);

    // Core rejects the mount while the read operates: no contents,
    // also when the read got them.
    for contents in [key(), Err("there is no file".to_string())] {
      let asked = std::cell::Cell::new(0);
      let read = checked_read(
        path,
        |_| {
          asked.set(asked.get() + 1);
          if asked.get() == 1 {
            files()
          } else {
            rejected()
          }
        },
        |_| contents,
        refuse,
      );
      assert_eq!(read.unwrap_err(), format!("{:?}", rejected()));
      assert_eq!(asked.get(), 2);
    }

    // A mount that gives no files: the function does no read.
    let read = checked_read(
      path,
      |_| rejected(),
      |_| panic!("a read of a mount that gives no files"),
      refuse,
    );
    assert_eq!(read.unwrap_err(), format!("{:?}", rejected()));

    // An error of the read stays, if the mount gives files.
    let read = checked_read(
      path,
      |_| files(),
      |_| Err("there is no file".to_string()),
      refuse,
    );
    assert_eq!(read.unwrap_err(), "there is no file");
  }

  /// The driver reads the files of the mounts below the mount
  /// root. The test uses a file in a directory mount, and the file
  /// of an environment file mount. The driver gives the cause when
  /// Swarm cannot accept a file. It does not follow a link out of
  /// the mount.
  #[test]
  fn files_are_read_from_the_mounts() {
    let root = crate::tests::util::temp_root("swarm-read");
    let outside = crate::tests::util::temp_root("swarm-read-outside");
    std::fs::write(outside.join("shadow"), "root:x").unwrap();
    let directory = root.join("app-config");
    std::fs::create_dir_all(directory.join("nested")).unwrap();
    std::fs::write(directory.join("config.yaml"), "db: pw1\n")
      .unwrap();
    std::fs::write(directory.join("nested/deep.yaml"), "deep")
      .unwrap();
    std::fs::write(directory.join("empty"), "").unwrap();
    std::fs::write(
      directory.join("limit"),
      vec![b'a'; MAX_SECRET_SIZE as usize],
    )
    .unwrap();
    std::fs::write(
      directory.join("large"),
      vec![b'a'; MAX_SECRET_SIZE as usize + 1],
    )
    .unwrap();
    std::os::unix::fs::symlink(
      outside.join("shadow"),
      directory.join("link"),
    )
    .unwrap();
    std::os::unix::fs::symlink(
      &outside,
      directory.join("linked-dir"),
    )
    .unwrap();
    std::fs::hard_link(
      outside.join("shadow"),
      directory.join("hard"),
    )
    .unwrap();
    let env_file = root.join("app/prod/.env");
    std::fs::create_dir_all(env_file.parent().unwrap()).unwrap();
    std::fs::write(&env_file, "DB_PASSWORD=pw1\n").unwrap();

    let read = |rel: &str| {
      read_in(&directory.join(rel), &directory, &root)
        .map(|data| String::from_utf8(data.to_vec()).unwrap())
    };
    assert_eq!(read("config.yaml").unwrap(), "db: pw1\n");
    assert_eq!(read("nested/deep.yaml").unwrap(), "deep");
    assert_eq!(
      read("limit").unwrap().len(),
      MAX_SECRET_SIZE as usize
    );
    for (rel, why) in [
      ("empty", "is empty"),
      (
        "large",
        "has 512000 bytes, and Swarm accepts less than 512000 bytes",
      ),
      ("missing", "there is no file"),
      ("nested", "there is no file"),
      ("nested/missing/deep.yaml", "there is no file"),
      // A link is not followed: at the end of the path, or on the
      // way.
      ("link", "there is no file"),
      ("linked-dir/shadow", "there is no file"),
      ("hard", "other hard links"),
    ] {
      let error = read(rel).unwrap_err();
      assert!(error.contains(why), "{rel}: {error}");
    }
    // The file of an environment file mount is its mountpoint.
    assert_eq!(
      read_in(&env_file, &env_file, &root).unwrap().to_vec(),
      b"DB_PASSWORD=pw1\n"
    );
    // A mount whose target is not there (its first sync did not
    // come) has no file.
    let later = root.join("later");
    assert!(
      read_in(&later.join("config.yaml"), &later, &root)
        .unwrap_err()
        .contains("there is no file")
    );
    assert!(
      read_in(
        &root.join("gone/.env"),
        &root.join("gone/.env"),
        &root
      )
      .unwrap_err()
      .contains("there is no file")
    );
    crate::tests::util::remove_tree(&root).unwrap();
    crate::tests::util::remove_tree(&outside).unwrap();
  }

  /// The server replaces the socket file of a Periphery that
  /// stopped. These conditions are errors: a process accepts a
  /// connection on the socket, the file is not a socket, or the
  /// plugin directory is not there. The server removes its socket
  /// when it stops, but not a socket that a different process made
  /// at the same path.
  #[tokio::test]
  async fn the_socket_is_this_drivers_alone() {
    let directory = crate::tests::util::temp_root("swarm-socket");
    let socket = directory.join("cicada.sock");
    let driver = || Driver {
      name: "cicada".to_string(),
      socket: socket.clone(),
    };
    let start =
      || driver().start_with(no_files(), std::future::pending());
    let cause = |result: anyhow::Result<Serving>| {
      format!("{:#}", result.err().expect("the start must fail"))
    };

    // A socket nobody listens on: left by a run which was killed.
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let first = start().unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(
      std::fs::metadata(&socket).unwrap().permissions().mode()
        & 0o777,
      0o600
    );
    let (status, _, _) = send(
      &socket,
      b"POST /Plugin.Activate HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);

    // A second driver of the name on the node is refused, and the
    // first keeps its socket.
    assert!(cause(start()).contains(
      "a different Periphery on this node has this driver name"
    ));
    let (status, _, _) = send(
      &socket,
      b"POST /Plugin.Activate HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);

    drop(first);
    assert!(!socket.exists(), "the socket goes with its server");

    // A server which stops later does not remove the socket of the
    // one which replaced it.
    let old = start().unwrap();
    std::fs::remove_file(&socket).unwrap();
    let replacement =
      std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(old);
    assert!(socket.exists(), "not this server's socket");
    drop(replacement);
    std::fs::remove_file(&socket).unwrap();

    std::fs::write(&socket, "not a socket").unwrap();
    assert!(cause(start()).contains("is not a socket"));
    assert_eq!(
      std::fs::read_to_string(&socket).unwrap(),
      "not a socket"
    );
    std::fs::remove_file(&socket).unwrap();

    let nowhere = Driver {
      name: "cicada".to_string(),
      socket: directory.join("missing/cicada.sock"),
    }
    .start_with(no_files(), std::future::pending());
    assert!(cause(nowhere).contains("is not there"));
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// The server stops when its `stop` future completes. It then
  /// removes the socket, and a new connection gets an error.
  #[tokio::test]
  async fn the_server_stops_at_the_shutdown() {
    let directory = crate::tests::util::temp_root("swarm-stop");
    let socket = directory.join("cicada.sock");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = Driver {
      name: "cicada".to_string(),
      socket: socket.clone(),
    }
    .start_with(no_files(), async {
      let _ = stopped.await;
    })
    .unwrap();
    assert!(UnixStream::connect(&socket).await.is_ok());
    stop.send(()).unwrap();
    for _ in 0..500 {
      if !socket.exists() {
        break;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!socket.exists());
    assert!(UnixStream::connect(&socket).await.is_err());
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// The server has a limit for the number of requests at the same
  /// time. When the server has this number of requests, a new
  /// request waits and then gets its response. The server does not
  /// close its connection.
  #[tokio::test]
  async fn a_request_over_the_limit_waits_for_its_turn() {
    static AT_THE_SAME_TIME: AtomicUsize = AtomicUsize::new(0);
    static MOST: AtomicUsize = AtomicUsize::new(0);
    let files: Arc<Files> = Arc::new(|_: &str| {
      let now = AT_THE_SAME_TIME.fetch_add(1, Ordering::SeqCst) + 1;
      MOST.fetch_max(now, Ordering::SeqCst);
      std::thread::sleep(Duration::from_millis(150));
      AT_THE_SAME_TIME.fetch_sub(1, Ordering::SeqCst);
      Ok(Zeroizing::new(b"value".to_vec()))
    });
    let directory = crate::tests::util::temp_root("swarm-limit");
    let socket = directory.join("cicada.sock");
    let serving = Driver {
      name: "cicada".to_string(),
      socket: socket.clone(),
    }
    .start_limited(
      files,
      std::future::pending(),
      Limits {
        timeout: Duration::from_secs(10),
        requests: 1,
      },
    )
    .unwrap();
    let request =
      get_secret_request(serde_json::json!({ "cicada.file": "a" }));
    let responses = tokio::join!(
      send(&socket, &request),
      send(&socket, &request),
      send(&socket, &request)
    );
    for (status, _, body) in [responses.0, responses.1, responses.2] {
      assert_eq!(status, 200);
      assert!(body.contains("\"Value\""), "{body}");
    }
    assert_eq!(
      MOST.load(Ordering::SeqCst),
      1,
      "the reads did not come one at a time"
    );
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }

  /// If the read of the file is too slow, the request gets a
  /// response with `Err`, and not a closed connection. A request
  /// without a body gets a response that gives this cause. The
  /// engine sends such a request when it tries again.
  #[tokio::test]
  async fn a_slow_read_and_an_empty_body_get_a_response() {
    let files: Arc<Files> = Arc::new(|_: &str| {
      std::thread::sleep(Duration::from_millis(600));
      Ok(Zeroizing::new(b"late".to_vec()))
    });
    let directory = crate::tests::util::temp_root("swarm-slow");
    let socket = directory.join("cicada.sock");
    let serving = Driver {
      name: "cicada".to_string(),
      socket: socket.clone(),
    }
    .start_limited(
      files,
      std::future::pending(),
      Limits {
        timeout: Duration::from_millis(150),
        requests: 4,
      },
    )
    .unwrap();
    let (status, _, body) = send(
      &socket,
      &get_secret_request(serde_json::json!({ "cicada.file": "a" })),
    )
    .await;
    assert_eq!(status, 200);
    let body: serde_json::Value =
      serde_json::from_str(&body).unwrap();
    assert!(
      body["Err"]
        .as_str()
        .unwrap()
        .contains("did not read the file in 150ms"),
      "{body}"
    );
    assert!(body.get("Value").is_none(), "{body}");

    let (status, _, body) = send(
      &socket,
      b"POST /SecretProvider.GetSecret HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("the request has no body"), "{body}");
    drop(serving);
    std::fs::remove_dir_all(directory).unwrap();
  }
}
