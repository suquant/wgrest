//! What the build for a router has in place of `upgrade` and `uninstall`: there wgrest is a
//! package, and only the package manager knows what belongs to it.

pub mod upgrade {
    use crate::cli::shell::{Done, Fail, Shell};

    pub const USAGE: &str = "wgrest is a package of this router. To upgrade it:
  opkg update && opkg upgrade wgrest   (OpenWrt 24.10)
  apk update && apk upgrade wgrest     (OpenWrt 25.12)";

    pub fn run(_: &mut Shell, _: &[String]) -> Done {
        Err(Fail::Usage(USAGE))
    }
}

pub mod uninstall {
    use crate::cli::shell::{Done, Fail, Shell};

    pub const USAGE: &str = "wgrest is a package of this router. To remove it:
  opkg remove wgrest   (OpenWrt 24.10)
  apk del wgrest       (OpenWrt 25.12)";

    pub fn run(_: &mut Shell, _: &[String]) -> Done {
        Err(Fail::Usage(USAGE))
    }
}
