use goblin::{Object, mach::Mach};

// Regression test for m4b/goblin#542: a 64-bit Mach-O whose symbol count
// is far larger than the bytes present must not yield one item per claimed
// symbol. The iterator should stop after the first read error.
#[test]
fn symbols_stop_after_truncated_table() {
    let data = include_bytes!("data/poc-symbols.macho");
    let Ok(Object::Mach(Mach::Binary(m))) = Object::parse(data) else {
        panic!("PoC did not parse as a 64-bit Mach-O binary");
    };
    let yielded = m.symbols().take(10_000_000).count();
    assert!(
        yielded < 1000,
        "symbols() yielded {yielded} items from a truncated table"
    );
}
