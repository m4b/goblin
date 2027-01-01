use std::env;
use std::fs;
use std::path::PathBuf;

use goblin::archive::*;
use scroll::Pread;

#[test]
fn parse_file_header() {
    let file_header: [u8; SIZEOF_HEADER] = [
        0x2f, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x30, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x30, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x30, 0x20, 0x20, 0x20, 0x20, 0x20, 0x30, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x38, 0x32, 0x34, 0x34, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x60, 0x0a,
    ];
    let buffer = &file_header[..];
    match buffer.pread::<MemberHeader>(0) {
        Err(e) => panic!("could not read the buffer: {:?}", e),
        Ok(file_header2) => {
            let file_header = MemberHeader {
                identifier: [
                    0x2f, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
                    0x20, 0x20, 0x20,
                ],
                timestamp: [48, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32, 32],
                owner_id: [48, 32, 32, 32, 32, 32],
                group_id: [48, 32, 32, 32, 32, 32],
                mode: [48, 32, 32, 32, 32, 32, 32, 32],
                file_size: [56, 50, 52, 52, 32, 32, 32, 32, 32, 32],
                terminator: [96, 10],
            };
            assert_eq!(file_header, file_header2)
        }
    }
}

#[test]
fn parse_archive() {
    let crt1a: Vec<u8> = include!("../etc/crt1a.rs");
    const START: &str = "_start";
    match Archive::parse(&crt1a) {
        Ok(archive) => {
            assert_eq!(archive.member_of_symbol(START), Some("crt1.o"));
            if let Some(member) = archive.get("crt1.o") {
                assert_eq!(member.offset, 194);
                assert_eq!(member.size(), 1928)
            } else {
                panic!("could not get crt1.o");
            }
            assert_eq!(archive.len(), 1);
            assert_eq!(archive.get_at(0).unwrap().extended_name(), "crt1.o");
        }
        Err(err) => panic!("could not parse archive: {:?}", err),
    };
}

fn archive_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name,
        0,
        0,
        0,
        644,
        data.len()
    )
    .into_bytes();
    bytes.extend_from_slice(data);
    if data.len() % 2 == 1 {
        bytes.push(b'\n');
    }
    bytes
}

fn archive_with_long_names(names: &[u8], second_name: &str) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend(archive_member("//", names));
    bytes.extend(archive_member("/0", b"one"));
    bytes.extend(archive_member(second_name, b"two"));
    bytes.extend(archive_member("short.o/", b"three"));
    bytes
}

#[test]
fn parse_msvc_long_names() {
    let bytes = archive_with_long_names(
        b"first_long_member.obj\0dir/second_long_member.obj\0",
        "/22",
    );
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(
        archive.members(),
        [
            "dir/second_long_member.obj",
            "first_long_member.obj",
            "short.o"
        ]
    );
    assert_eq!(
        archive.extract("first_long_member.obj", &bytes).unwrap(),
        b"one"
    );
    assert_eq!(
        archive
            .extract("dir/second_long_member.obj", &bytes)
            .unwrap(),
        b"two"
    );
    assert_eq!(archive.extract("short.o", &bytes).unwrap(), b"three");
}

#[test]
fn parse_gnu_long_names() {
    let bytes =
        archive_with_long_names(b"first_long_member.o/\ndir/second_long_member.o/\n", "/21");
    let archive = Archive::parse(&bytes).unwrap();
    assert_eq!(
        archive.members(),
        ["dir/second_long_member.o", "first_long_member.o", "short.o"]
    );
    assert_eq!(
        archive.extract("first_long_member.o", &bytes).unwrap(),
        b"one"
    );
    assert_eq!(
        archive.extract("dir/second_long_member.o", &bytes).unwrap(),
        b"two"
    );
    assert_eq!(archive.extract("short.o", &bytes).unwrap(), b"three");
}

fn get_libgoblin_rlib() -> PathBuf {
    // The test binary lives in `<build dir>/.../deps/`. Older cargo puts the final
    // `libgoblin.rlib` next to `deps/`; newer cargo may lay the build directory out
    // differently, so look in every ancestor and then below the target directory.
    let me = env::current_exe().unwrap();
    for dir in me.ancestors().skip(1) {
        let candidate = dir.join("libgoblin.rlib");
        if candidate.exists() {
            return candidate;
        }
    }
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
    find_file(&target, "libgoblin.rlib", 4).unwrap_or_else(|| {
        panic!(
            "libgoblin.rlib not found from {:?} or under {:?}",
            me, target
        )
    })
}

fn find_file(dir: &std::path::Path, name: &str, depth: usize) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.file_name().map_or(false, |n| n == name) {
            return Some(path);
        }
        if depth > 0 && path.is_dir() {
            if let Some(found) = find_file(&path, name, depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

// Cannot run this on Windows because *.rlib type on Windows is unknown
#[cfg(not(windows))]
#[test]
fn parse_self() {
    let path = get_libgoblin_rlib();
    let buffer = fs::read(path).expect("run `cargo build` first?");

    let archive = Archive::parse(&buffer).expect("parse rlib");

    // check that the archive has a useful symbol table by counting the total number of symbols
    let symbol_count: usize = archive
        .summarize()
        .into_iter()
        .map(|(_member_name, _member_index, ref symbols)| symbols.len())
        .sum();
    assert!(symbol_count > 500);

    let goblin_object_name = archive
        .members()
        .into_iter()
        .find(|member| {
            println!("member: {:?}", member);
            member.ends_with("goblin-archive.o")    // < 1.18
                || (member.starts_with("goblin") && member.ends_with("0.o")) // >= 1.18 && < 1.22
                || (member.starts_with("goblin") && member.ends_with("rust-cgu.o")) // = 1.22
                || (member.starts_with("goblin") && member.ends_with("rcgu.o")) // >= nightly 1.23
        })
        .expect("goblin-<hash>.0.o not found");

    let bytes = archive
        .extract(goblin_object_name, &buffer)
        .expect("extract goblin object");
    match goblin::Object::parse(&bytes).expect("parse object") {
        goblin::Object::Elf(elf) => {
            assert!(elf.entry == 0);
        }
        goblin::Object::Mach(goblin::mach::Mach::Binary(macho)) => {
            assert_eq!(macho.header.filetype, goblin::mach::header::MH_OBJECT);
            assert_eq!(macho.entry, 0);
        }
        other => {
            panic!("unexpected Object::parse result: {:?}", other);
        }
    }
}
