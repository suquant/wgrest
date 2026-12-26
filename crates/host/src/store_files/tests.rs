use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use wgrest_core::model::Secret;

use super::*;

pub(super) mod cut;

const OURS: &str = "[Interface]\n# Adopted = none\nPrivateKey = SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY=\nAddress = 10.0.0.1/24\nListenPort = 1\n";

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wgrest-store-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/wireguard")).unwrap();
        fs::write(dir.join("etc/wireguard/wg0.conf"), OURS).unwrap();
        fs::write(dir.join("etc/wireguard/other.conf"), "[Interface]\n").unwrap();
        Self(dir)
    }

    fn read(&self, path: &str) -> Option<String> {
        fs::read_to_string(self.0.join(path)).ok()
    }

    /// No temporary file is left anywhere.
    fn clean(&self) {
        for dir in ["etc/wireguard", "var/lib/wgrest"] {
            for entry in fs::read_dir(self.0.join(dir)).into_iter().flatten() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                assert!(!name.ends_with(TEMP) && name != "next.json", "{name}");
            }
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with(loaded: &Loaded, text: &str) -> Bundle {
    let mut to = loaded.raw.clone();
    let file = "wireguard/wg0.conf".parse().unwrap();
    to.files.insert(file, Secret::new(text.to_owned()));
    to
}

/// The `next.json` of a save that was cut: what shall be, and what was there before.
fn cut(from: &Loaded, text: &str) -> Vec<u8> {
    let file: BundleFile = "wireguard/wg0.conf".parse().unwrap();
    let before = from
        .raw
        .files
        .get(&file)
        .map(|t| hash(t.expose().as_bytes()));
    let mut to = with(from, text);
    let was: Was = [(file, before)].into();
    to.rest
        .insert(WAS.to_owned(), serde_json::to_value(was).unwrap());
    serde_json::to_vec(&to).unwrap()
}

#[test]
fn only_our_files_are_read_and_a_save_replaces_them_whole() {
    let root = Root::new("save");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    assert_eq!(loaded.raw.files.len(), 1);
    assert_eq!(loaded.state.networks.len(), 1);

    let new = format!("{OURS}# more\n");
    let saved = store.save(&loaded, &with(&loaded, &new)).unwrap();
    assert_ne!(saved.revision, loaded.revision);
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(new.clone()));
    let mode = fs::metadata(root.0.join("etc/wireguard/wg0.conf")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    assert!(root
        .read("var/lib/wgrest/accepted.json")
        .unwrap()
        .contains("# more"));
    assert_eq!(
        root.read("etc/wireguard/other.conf"),
        Some("[Interface]\n".into())
    );
    root.clean();
    // And once more, from what the save returned.
    store.save(&saved, &with(&saved, OURS)).unwrap();
}

#[test]
fn files_hold_no_copy_to_go_back_to_as_uci_does() {
    let root = Root::new("hold");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    assert_eq!(store.hold(Some(&loaded)), Ok(()));
    assert_eq!(store.hold(None), Ok(()));
}

#[test]
fn an_edit_from_outside_stops_the_save() {
    let root = Root::new("edit");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    let edited = format!("{OURS}# by hand\n");
    fs::write(root.0.join("etc/wireguard/wg0.conf"), &edited).unwrap();
    let result = store.save(&loaded, &with(&loaded, "x"));
    assert_eq!(result, Err(StoreError::ChangedOnDisk));
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(edited));
    root.clean();
}

#[test]
fn a_save_that_was_cut_is_finished_and_an_unfinished_one_dropped() {
    let root = Root::new("cut");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    // Cut before next.json: only a temporary file.
    fs::write(root.0.join(format!("etc/wireguard/wg0.conf{TEMP}")), "half").unwrap();
    assert_eq!(
        FileStore::at(&root.0).load().unwrap().revision,
        loaded.revision
    );
    root.clean();
    // Cut after next.json: the change is saved.
    let new = format!("{OURS}# saved\n");
    fs::create_dir_all(root.0.join("var/lib/wgrest")).unwrap();
    fs::write(root.0.join("var/lib/wgrest/next.json"), cut(&loaded, &new)).unwrap();
    FileStore::at(&root.0).load().unwrap();
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(new));
    assert!(root.read("var/lib/wgrest/accepted.json").is_some());
    root.clean();
}
// Append to crates/host/src/store_files/tests.rs. All three are red at 87bd3da (store.log).

fn two() -> String {
    OURS.replace("10.0.0.1", "10.0.1.1").replace("GVs", "GVt")
}

#[test]
fn a_file_that_is_no_longer_ours_survives_the_next_save() {
    let root = Root::new("gone");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    store
        .save(&loaded, &with(&loaded, &format!("{OURS}# a\n")))
        .unwrap();
    // The person takes wg1 away from wgrest: our line goes, the file stays.
    let theirs = two().replace("# Adopted = none\n", "");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), &theirs).unwrap();
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    store
        .save(&loaded, &with(&loaded, &format!("{OURS}# b\n")))
        .unwrap();
    assert_eq!(root.read("etc/wireguard/wg1.conf"), Some(theirs));
}

#[test]
fn a_file_that_is_not_text_survives_the_next_save() {
    let root = Root::new("latin");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    store
        .save(&loaded, &with(&loaded, &format!("{OURS}# a\n")))
        .unwrap();
    let mut latin = two().into_bytes();
    latin.extend_from_slice(b"# caf\xe9\n");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), &latin).unwrap();
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    store
        .save(&loaded, &with(&loaded, &format!("{OURS}# b\n")))
        .unwrap();
    assert!(root.0.join("etc/wireguard/wg1.conf").exists());
}

#[test]
fn a_new_network_does_not_take_a_strangers_file() {
    let root = Root::new("new");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    let mut to = loaded.raw.clone();
    to.files.insert(
        "wireguard/other.conf".parse().unwrap(),
        Secret::new(OURS.to_owned()),
    );
    let _ = store.save(&loaded, &to);
    assert_eq!(
        root.read("etc/wireguard/other.conf"),
        Some("[Interface]\n".into())
    );
}

#[test]
fn what_is_not_as_accepted_or_not_ours_is_found() {
    let root = Root::new("found");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    let names = |store: &FileStore| -> Vec<(String, bool)> {
        let found = store.found().unwrap();
        found
            .iter()
            .map(|(net, text)| (net.to_string(), text.is_some()))
            .collect()
    };
    // Before any save the line alone counts.
    assert_eq!(names(&store), [("other".to_owned(), true)]);
    store
        .save(&loaded, &with(&loaded, &format!("{OURS}# a\n")))
        .unwrap();
    fs::write(root.0.join("etc/wireguard/wg0.conf"), OURS).unwrap();
    fs::remove_file(root.0.join("etc/wireguard/wg1.conf")).unwrap();
    assert_eq!(
        names(&store),
        [("other", true), ("wg0", true), ("wg1", false)].map(|(n, t)| (n.to_owned(), t))
    );
}

#[test]
fn an_edit_of_one_network_is_undone_by_a_save_from_it_and_does_not_hold_up_another() {
    let root = Root::new("undo");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let mut store = FileStore::at(&root.0);
    let accepted = store.load().unwrap();
    let edited = format!("{}# by hand\n", two());
    fs::write(root.0.join("etc/wireguard/wg1.conf"), &edited).unwrap();
    // wg0 changes; the edit of wg1 stays.
    let saved = store
        .save(&accepted, &with(&accepted, &format!("{OURS}# a\n")))
        .unwrap();
    assert_eq!(root.read("etc/wireguard/wg1.conf"), Some(edited.clone()));
    // Undo: from the found text to the accepted one.
    let mut from = saved.clone();
    let file = "wireguard/wg1.conf".parse().unwrap();
    from.raw.files.insert(file, Secret::new(edited));
    store.save(&from, &saved.raw).unwrap();
    assert_eq!(root.read("etc/wireguard/wg1.conf"), Some(two()));
    root.clean();
}

#[test]
fn a_removed_network_loses_its_file() {
    let root = Root::new("remove");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    let mut to = loaded.raw.clone();
    to.files.clear();
    store.save(&loaded, &to).unwrap();
    assert_eq!(root.read("etc/wireguard/wg0.conf"), None);
    root.clean();
}

// A cut save knows what was there before; without that note nothing on the disk is touched.
#[test]
fn a_cut_save_without_its_note_writes_over_nothing() {
    let root = Root::new("note");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    fs::create_dir_all(root.0.join("var/lib/wgrest")).unwrap();
    let next = serde_json::to_vec(&with(&loaded, &format!("{OURS}# saved\n"))).unwrap();
    fs::write(root.0.join("var/lib/wgrest/next.json"), next).unwrap();
    let edited = format!("{OURS}# by hand\n");
    fs::write(root.0.join("etc/wireguard/wg0.conf"), &edited).unwrap();
    assert!(matches!(
        FileStore::at(&root.0).load(),
        Err(StoreError::Broken(_))
    ));
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(edited));
}

#[test]
fn a_cut_save_leaves_what_was_edited_before_the_restart() {
    let root = Root::new("late");
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    fs::create_dir_all(root.0.join("var/lib/wgrest")).unwrap();
    let next = cut(&loaded, &format!("{OURS}# saved\n"));
    fs::write(root.0.join("var/lib/wgrest/next.json"), next).unwrap();
    let edited = format!("{OURS}# by hand\n");
    fs::write(root.0.join("etc/wireguard/wg0.conf"), &edited).unwrap();
    FileStore::at(&root.0).load().unwrap();
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(edited));
}

/// Loads, changes `wg0` and saves; what the save said.
fn save_wg0(root: &Root, text: &str) -> Result<Loaded, StoreError> {
    let mut store = FileStore::at(&root.0);
    let loaded = store.load()?;
    store.save(&loaded, &with(&loaded, text))
}

fn add_file(root: &Root, name: &str) -> Result<Loaded, StoreError> {
    let mut store = FileStore::at(&root.0);
    let loaded = store.load()?;
    let mut to = loaded.raw.clone();
    to.files.insert(name.parse().unwrap(), Secret::new(two()));
    store.save(&loaded, &to)
}

// What is not a file is somebody's own: it stops no start and no other network, and stays.
#[test]
fn a_folder_or_a_pipe_in_the_place_of_a_file_holds_nothing_up_and_stays() {
    let root = Root::new("folder");
    let dir = root.0.join("etc/wireguard");
    fs::create_dir(dir.join("wg1.conf")).unwrap();
    let pipe = std::process::Command::new("mkfifo")
        .arg(dir.join("wg2.conf"))
        .status();
    assert!(pipe.unwrap().success());
    save_wg0(&root, &format!("{OURS}# a\n")).unwrap();
    for name in ["wireguard/wg1.conf", "wireguard/wg2.conf"] {
        assert_eq!(add_file(&root, name), Err(StoreError::ChangedOnDisk));
    }
    assert!(dir.join("wg1.conf").is_dir());
    assert!(!dir.join("wg2.conf").is_file() && dir.join("wg2.conf").exists());
    // One of ours that turned into a folder is found, and not as a deleted file.
    fs::remove_file(dir.join("wg0.conf")).unwrap();
    fs::create_dir(dir.join("wg0.conf")).unwrap();
    let found = FileStore::at(&root.0).found().unwrap();
    assert!(found
        .iter()
        .any(|(n, t)| n.as_str() == "wg0" && t.is_some()));
    root.clean();
}

#[test]
fn a_link_stays_a_link_and_the_file_it_leads_to_is_written() {
    let root = Root::new("link");
    let (dir, kept) = (root.0.join("etc/wireguard"), root.0.join("kept"));
    fs::create_dir(&kept).unwrap();
    fs::rename(dir.join("wg0.conf"), kept.join("home")).unwrap();
    std::os::unix::fs::symlink("../../kept/home", dir.join("wg0.conf")).unwrap();
    let new = format!("{OURS}# a\n");
    let saved = save_wg0(&root, &new).unwrap();
    assert!(dir.join("wg0.conf").is_symlink());
    assert_eq!(root.read("kept/home"), Some(new));
    // A cut before next.json leaves its temporary file there; the next start takes it away.
    fs::write(kept.join(format!("home{TEMP}")), "half").unwrap();
    let mut store = FileStore::at(&root.0);
    store.load().unwrap();
    assert_eq!(fs::read_dir(&kept).unwrap().count(), 1);
    // A removed network leaves neither the file with its key nor the link.
    let mut to = saved.raw.clone();
    to.files.clear();
    store.save(&saved, &to).unwrap();
    assert_eq!(fs::read_dir(&kept).unwrap().count(), 0);
    assert!(!dir.join("wg0.conf").is_symlink());
}

// It may lead to a disk that is not there yet.
#[test]
fn a_link_that_leads_nowhere_is_not_a_free_name() {
    let root = Root::new("nowhere");
    let link = root.0.join("etc/wireguard/wg1.conf");
    std::os::unix::fs::symlink("/nowhere/wg1.conf", &link).unwrap();
    std::os::unix::fs::symlink("wg2.conf", link.with_file_name("wg2.conf")).unwrap();
    for name in ["wireguard/wg1.conf", "wireguard/wg2.conf"] {
        assert_eq!(add_file(&root, name), Err(StoreError::ChangedOnDisk));
    }
    assert!(link.is_symlink());
    save_wg0(&root, &format!("{OURS}# a\n")).unwrap();
}

#[test]
fn a_restore_takes_no_strangers_file_and_no_edited_one() {
    let root = Root::new("restore");
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let saved = save_wg0(&root, &format!("{OURS}# a\n")).unwrap();
    let file = |name: &str, text: &str| {
        let name: BundleFile = name.parse().unwrap();
        (name, Secret::new(text.to_owned()))
    };
    let mut backup = saved.raw.clone();
    backup.files = [file("wireguard/other.conf", OURS)].into();
    // A stranger has this name: nothing at all is written or removed.
    let mut store = FileStore::at(&root.0);
    assert_eq!(store.save(&saved, &backup), Err(StoreError::ChangedOnDisk));
    // wg1 is not in the backup and was edited since: it is not removed.
    backup.files = [file("wireguard/wg0.conf", OURS)].into();
    let edited = format!("{}# by hand\n", two());
    fs::write(root.0.join("etc/wireguard/wg1.conf"), &edited).unwrap();
    assert_eq!(store.save(&saved, &backup), Err(StoreError::ChangedOnDisk));
    assert_eq!(root.read("etc/wireguard/wg1.conf"), Some(edited));
    assert_eq!(
        root.read("etc/wireguard/other.conf"),
        Some("[Interface]\n".into())
    );
    assert_eq!(
        root.read("etc/wireguard/wg0.conf"),
        Some(format!("{OURS}# a\n"))
    );
    // Without either it is whole, and the file that is not in it goes.
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    store.save(&saved, &backup).unwrap();
    assert_eq!(root.read("etc/wireguard/wg1.conf"), None);
    assert_eq!(root.read("etc/wireguard/wg0.conf"), Some(OURS.to_owned()));
    root.clean();
}

#[test]
fn undo_brings_back_a_deleted_file_and_a_removed_mark_but_no_file_it_was_not_shown() {
    let root = Root::new("undo2");
    let saved = save_wg0(&root, &format!("{OURS}# a\n")).unwrap();
    let path = root.0.join("etc/wireguard/wg0.conf");
    let file: BundleFile = "wireguard/wg0.conf".parse().unwrap();
    let accepted = Some(format!("{OURS}# a\n"));
    let mut store = FileStore::at(&root.0);
    let unmarked = OURS.replace("# Adopted = none\n", "");
    for shown in [None, Some(unmarked)] {
        match &shown {
            Some(text) => fs::write(&path, text).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let found = store.found().unwrap();
        let text = &found.iter().find(|f| f.0.as_str() == "wg0").unwrap().1;
        assert_eq!(text.as_ref().map(Secret::expose), shown.as_deref());
        let mut from = saved.clone();
        from.raw.files.remove(&file);
        from.raw
            .files
            .extend(text.clone().map(|t| (file.clone(), t)));
        // Edited once more after it was shown: that edit stays.
        fs::write(&path, "later").unwrap();
        assert_eq!(
            store.save(&from, &saved.raw),
            Err(StoreError::ChangedOnDisk)
        );
        assert_eq!(root.read("etc/wireguard/wg0.conf"), Some("later".into()));
        match &shown {
            Some(text) => fs::write(&path, text).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        store.save(&from, &saved.raw).unwrap();
        assert_eq!(root.read("etc/wireguard/wg0.conf"), accepted);
    }
    root.clean();
}

#[test]
fn load_gives_the_accepted_copy_of_a_network_that_was_edited_broken_or_deleted() {
    let root = Root::new("accepted");
    let accepted = format!("{OURS}# a\n");
    save_wg0(&root, &accepted).unwrap();
    let path = root.0.join("etc/wireguard/wg0.conf");
    let file: BundleFile = "wireguard/wg0.conf".parse().unwrap();
    let text = |l: &Loaded| l.raw.files.get(&file).map(|t| t.expose().to_owned());
    let edits = [
        Some(&b"# by hand\n[Interface]\n"[..]),
        Some(&[0xff, 0xfe]),
        None,
    ];
    for (turn, on_disk) in edits.into_iter().enumerate() {
        match on_disk {
            Some(bytes) => fs::write(&path, bytes).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let mut store = FileStore::at(&root.0);
        let loaded = store.load().unwrap();
        assert_eq!(text(&loaded), Some(accepted.clone()), "{on_disk:?}");
        assert_eq!(loaded.state.networks.len(), 1);
        assert_eq!(store.found().unwrap().len(), 2, "wg0 and other");
        // The next save keeps the copy, and Undo with it.
        let mut to = loaded.raw.clone();
        let settings = "wgrest.conf".parse().unwrap();
        to.files
            .insert(settings, Secret::new(format!("[Server]\n# {turn}\n")));
        store.save(&loaded, &to).unwrap();
        let kept = root.read("var/lib/wgrest/accepted.json").unwrap();
        assert!(kept.contains("# a"), "{kept}");
    }
}

#[test]
fn settings_that_are_edited_by_hand_are_taken_over_if_they_can_be_read() {
    let root = Root::new("settings");
    let path = root.0.join("etc/wgrest/wgrest.conf");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut store = FileStore::at(&root.0);
    // The first load accepts what is there, so an edit before the first save is seen.
    fs::write(&path, "[Server]\n# Address = a.example.net\n").unwrap();
    store.load().unwrap();
    let stamp = store.stamp().unwrap();
    let address = |l: &Loaded| l.state.server.address.as_ref().map(ToString::to_string);
    fs::write(&path, "[Server]\n# Address = bb.example.net\n").unwrap();
    assert_ne!(store.stamp().unwrap(), stamp);
    let loaded = store.load().unwrap();
    assert_eq!(address(&loaded), Some("bb.example.net".into()));
    for broken in ["[Server]\n# Address = not an address\n", ""] {
        if broken.is_empty() {
            fs::remove_file(&path).unwrap();
        } else {
            fs::write(&path, broken).unwrap();
        }
        let loaded = store.load().unwrap();
        assert_eq!(address(&loaded), Some("bb.example.net".into()));
        // Also a file that is gone is said: the next change of the settings is refused.
        assert_eq!(loaded.broken.len(), 1, "{broken}");
    }
}

#[test]
fn a_file_copied_here_by_hand_is_found_and_not_taken() {
    let root = Root::new("copied");
    let mut store = FileStore::at(&root.0);
    store.load().unwrap();
    fs::write(root.0.join("etc/wireguard/wg1.conf"), two()).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.state.networks.len(), 1);
    assert!(store.found().unwrap().iter().any(|f| f.0.as_str() == "wg1"));
}

#[test]
fn a_look_from_outside_writes_nothing() {
    let root = Root::new("peek");
    let loaded = FileStore::at(&root.0).peek().unwrap();
    assert_eq!(loaded.state.networks.len(), 1);
    assert_eq!(root.read("var/lib/wgrest/accepted.json"), None);
    // While a save is under way there is no state to look at.
    fs::create_dir_all(root.0.join("var/lib/wgrest")).unwrap();
    fs::write(root.0.join("var/lib/wgrest/next.json"), cut(&loaded, OURS)).unwrap();
    assert_eq!(
        FileStore::at(&root.0).peek(),
        Err(StoreError::ChangedOnDisk)
    );
}

#[test]
fn an_exit_whose_file_is_gone_is_said_and_can_be_removed() {
    let root = Root::new("gone");
    let exit = "[Interface]\n# Name = provider\nPrivateKey = KCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkc=\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = SGVsbG8gdGhpcyBpcyBub3QgYSByZWFsIGtleSAxMjM=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820\n";
    let path = root.0.join("etc/wgrest/exits/7101.conf");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, exit).unwrap();
    let mut store = FileStore::at(&root.0);
    assert_eq!(store.load().unwrap().broken, []);
    fs::remove_file(&path).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.state.exits.len(), 1, "it still runs");
    assert_eq!(loaded.broken.len(), 1);
    assert_eq!(loaded.broken[0].file, "exits/7101.conf");
    let mut to = loaded.raw.clone();
    to.files.remove(&"exits/7101.conf".parse().unwrap());
    let saved = store.save(&loaded, &to).unwrap();
    assert!(saved.state.exits.is_empty());
    assert_eq!(store.load().unwrap().broken, []);
    root.clean();
}
