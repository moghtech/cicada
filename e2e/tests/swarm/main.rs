//! The Docker Swarm module: Cicada against a two-node swarm in
//! docker. `hooks` covers what a Periphery does with the swarm
//! through the engine's API (the `service=` hook, the `container=`
//! one leaving a service's tasks alone); `loader` an application
//! embedding the loader as a replicated service.
//!
//! Four tests deploy the stack files of the repository, each with the
//! values of a deployment in one more file. Three of them use the
//! stack file in which Periphery is the secret driver of the swarm.
//! This stack has no mount, and each secret gives its source in its
//! labels. `secrets` examines the driver and the stack of an
//! application, from the first deploy to a second manager node.
//! `rejected` examines the sources that Cicada rejects, with a driver
//! that has mounts in its configuration that cannot start. `declared`
//! examines the labels, the mounts that they start, and the restarts.
//! `volume` uses the stack file in which Periphery writes the files
//! of an application stack to a volume on each node.
//!
//! Each test brings up a swarm of its own and tears it down when it
//! ends, one at a time: the swarms share their containers' names
//! (see `cluster.rs`).

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

mod cluster;
mod declared;
mod fixtures;
mod hooks;
mod loader;
mod rejected;
mod secrets;
mod volume;
