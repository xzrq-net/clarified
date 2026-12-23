use clarified::sys::{CsumType, fs_info};

use crate::fixture::{Btrfs, Config, USER, as_user, run};

#[test]
fn reports_each_csum_algorithm() {
    let cases = [
        ("crc32c", CsumType::Crc32c, 4),
        ("xxhash", CsumType::XxHash64, 8),
        ("sha256", CsumType::Sha256, 32),
        ("blake2", CsumType::Blake2b, 32),
    ];
    for (csum, csum_type, csum_size) in cases {
        let fs = Btrfs::with(Config {
            csum,
            ..Config::default()
        });
        let info = fs_info(fs.root_fd()).unwrap();
        assert_eq!(
            (info.csum_type, info.csum_size),
            (csum_type, csum_size),
            "{csum}"
        );
        assert_eq!((info.sectorsize, info.nodesize), (4096, 16384));
        assert_eq!(info.num_devices, 1);
        assert_eq!(info.fsid, info.metadata_uuid);
    }
}

#[test]
fn fsid_matches_superblock() {
    let fs = Btrfs::new();
    let info = fs_info(fs.root_fd()).unwrap();
    // From the superblock. (`btrfs filesystem show` scans the devices of other
    // tests, too, and fails if one goes away.)
    let mnt = fs.root().to_str().unwrap();
    let device = run("findmnt", &["-n", "-o", "SOURCE", mnt]);
    let dump = run("btrfs", &["inspect-internal", "dump-super", device.trim()]);
    let uuid = (dump.lines())
        .find_map(|line| line.strip_prefix("fsid"))
        .unwrap()
        .trim();
    let hex: String = info.fsid.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(uuid.replace('-', ""), hex);
    assert_eq!(info.uuid(), uuid);
}

#[test]
fn unprivileged() {
    let fs = Btrfs::new();
    let info = as_user(USER, USER, || fs_info(fs.root_fd()));
    assert_eq!(info.unwrap().csum_type, CsumType::Crc32c);
}

#[test]
fn not_btrfs_is_enotty() {
    let tmp = std::fs::File::open("/tmp").unwrap();
    assert_eq!(
        fs_info(std::os::fd::AsFd::as_fd(&tmp)),
        Err(clarified::sys::Errno::NOTTY)
    );
}
