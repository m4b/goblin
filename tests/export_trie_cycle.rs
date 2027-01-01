use goblin::mach::{exports::ExportTrie, load_command::DyldInfoCommand};

#[test]
fn cyclic_export_trie_returns_error() {
    // The root's only child points back to the root.
    let bytes = [0x00, 0x01, b'a', 0x00, 0x00];
    let command = DyldInfoCommand {
        export_size: bytes.len() as u32,
        ..Default::default()
    };
    assert!(ExportTrie::new(&bytes, &command).exports(&[]).is_err());
}
