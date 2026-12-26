//! What a new build would do to the running engines.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use wgrest_core::model::Admission;
use wgrest_doubles::lock;
use wgrest_host::upgrade::compare;

use support::{files, keeper, world};

#[test]
fn a_build_that_reads_the_files_as_the_running_one_has_nothing_to_do() {
    let world = world(&files(false));
    let mut keeper = keeper(&world);
    let now = wgrest_core::tunnel::Now {
        wall: 1,
        boot: std::time::Duration::ZERO,
    };
    let engine = |state: &_| compare(state, world.engine.as_ref(), world.text.as_ref(), now);
    assert_eq!(engine(keeper.state()).unwrap(), "");

    // A build that drops a device, or finds no interface, says so.
    let mut state = keeper.state().clone();
    let device = state.networks[0].devices.remove(0);
    assert_eq!(engine(&state).unwrap(), "wg0: 0 to write, 1 to remove\n");
    assert!(matches!(device.admission, Admission::Active(_)));
    lock(&world.engine.nets).clear();
    let missing = engine(keeper.state()).unwrap();
    assert_eq!(missing, "wg0: the interface is not there\n");
    keeper.tick();
}
