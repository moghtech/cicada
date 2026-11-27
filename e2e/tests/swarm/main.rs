//! The Docker Swarm module: Cicada against a two-node swarm in
//! docker. `hooks` covers what a Periphery does with the swarm
//! through the engine's API (the `service=` hook, the `container=`
//! one leaving a service's tasks alone); `loader` an application
//! embedding the loader as a replicated service.
//!
//! Three tests deploy the stack files of the repository, each with
//! the values of a deployment in one more file. `secrets` uses the
//! stack file in which Periphery is the secret driver of the swarm.
//! `rejected` uses the same stack file, with mounts that Cicada
//! rejects. `volume` uses the stack file in which Periphery writes
//! the files of an application stack to a volume on each node.
//!
//! Each test brings up a swarm of its own and tears it down when it
//! ends, one at a time: the swarms share their containers' names
//! (see `cluster.rs`).

// An integration test links every dependency of the crate.
#![allow(unused_crate_dependencies)]

mod cluster;
mod fixtures;
mod hooks;
mod loader;
mod rejected;
mod secrets;
mod volume;
