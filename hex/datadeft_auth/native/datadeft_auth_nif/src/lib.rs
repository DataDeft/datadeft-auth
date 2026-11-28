#![deny(unsafe_code)]
//! Minimal BEAM crypto boundary. See ../../../CRYPTO-DEPENDENCIES.md.
//! No service logic, callbacks, resources, or infrastructure.

mod crypto;

rustler::init!("Elixir.DatadeftAuth.Native");
