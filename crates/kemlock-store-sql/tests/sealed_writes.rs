//! Every place in this crate that reads or writes one of the sealed columns goes through the seal.
//! A value written plain reads back as it is, and a sealed one read without the seal is bytes
//! nothing can use, so no other test notices a place that was missed.

use std::path::Path;

/// The database fields of the sealed columns, and the `column_seal::Column`s that seal each.
const COLUMNS: [(&str, [&str; 2]); 4] = [
    ("opaque_record", ["OpaqueRecord", "ChangeOpaqueRecord"]),
    ("opaque2_record", ["Opaque2Record", "Opaque2Record"]),
    (
        "wrapped_root_key",
        ["WrappedRootKey", "ChangeWrappedRootKey"],
    ),
    (
        "sealed_secret_key",
        ["SealedSecretKey", "ChangeSealedSecretKey"],
    ),
];
/// What a row or a row being written is called here. Domain values go by other names.
const ROWS: [&str; 4] = ["row.", "self.", "found.", "model."];

/// The functions of `source`, tests left out, comments too.
fn functions(source: &str) -> Vec<String> {
    let code = source.split("#[cfg(test)]").next().unwrap_or_default();
    let mut functions = vec![String::new()];
    for line in code.lines() {
        let line = line.trim();
        if line.starts_with("//") {
            continue;
        }
        let signature = line.starts_with("fn ")
            || line.starts_with("async fn ")
            || (line.starts_with("pub") && line.contains(" fn "));
        if signature {
            functions.push(String::new());
        }
        if let Some(function) = functions.last_mut() {
            function.push_str(line);
            function.push('\n');
        }
    }
    functions
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `function` takes the stored `field` out of a row, and whether it puts a value into it.
fn touches(function: &str, field: &str) -> (bool, bool) {
    let (mut read, mut written) = (false, false);
    for (at, _) in function.match_indices(field) {
        let before = &function[..at];
        let after = &function[at + field.len()..];
        if before.ends_with(is_name) || after.starts_with(is_name) {
            continue;
        }
        let set = after
            .strip_prefix(": Set(")
            .or_else(|| after.strip_prefix(" = Set("));
        if let Some(value) = set {
            // Writing nothing needs no seal.
            written |= !value.starts_with("None)") && !value.starts_with("Vec::new())");
        } else {
            read |= ROWS.iter().any(|row| before.ends_with(row)) && !after.starts_with(" = ");
        }
    }
    (read, written)
}

/// Whether `function` hands one of `columns` to `call`, or to `call` for an optional value.
fn passes(function: &str, columns: [&str; 2], call: &str) -> bool {
    columns.iter().any(|column| {
        let named = format!("Sealed::{column}");
        function.match_indices(&named).any(|(at, found)| {
            let called = function[..at].trim_end().strip_suffix('(');
            !function[at + found.len()..].starts_with(is_name)
                && called.is_some_and(|called| {
                    called.ends_with(call) || called.ends_with(&format!("{call}_optional"))
                })
        })
    })
}

/// What `function` leaves out for `field`: opening what it reads, sealing what it writes.
fn left_out(function: &str, field: &str, columns: [&str; 2]) -> Vec<&'static str> {
    let (read, written) = touches(function, field);
    let mut left = Vec::new();
    if read && !passes(function, columns, "open") {
        left.push("open");
    }
    if written && !passes(function, columns, "seal") {
        left.push("seal");
    }
    left
}

#[test]
fn every_read_and_write_of_a_sealed_column_goes_through_the_seal() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut folders = vec![source.join("repo"), source.join("tables")];
    let mut files = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).expect("the sources") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                folders.push(path);
            } else {
                files.push(path);
            }
        }
    }
    let mut checked = 0;
    let mut missed = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("a source file");
        for function in functions(&text) {
            for (field, columns) in COLUMNS {
                if touches(&function, field) == (false, false) {
                    continue;
                }
                checked += 1;
                for call in left_out(&function, field, columns) {
                    let name = function.lines().next().unwrap_or_default();
                    missed.push(format!(
                        "{}: {field} in `{name}` lacks {call}",
                        path.display()
                    ));
                }
            }
        }
    }
    assert!(
        missed.is_empty(),
        "these read or write a sealed column without column_seal:\n{}",
        missed.join("\n")
    );
    assert!(
        checked >= 8,
        "only {checked} uses found: has the code moved?"
    );
}

/// One of seal and open is not both.
#[test]
fn a_function_that_reads_and_writes_has_to_open_and_seal() {
    let columns = ["SealedSecretKey", "ChangeSealedSecretKey"];
    let read = "if row.sealed_secret_key == sent {}\n";
    let write = "row.sealed_secret_key = Set(Some(sent));\n";
    let open = "columns.open(Sealed::SealedSecretKey, id, stored);\n";
    let seal = "columns.seal_optional(\nSealed::SealedSecretKey,\nid, sent);\n";
    let left = |parts: &[&str]| left_out(&parts.concat(), "sealed_secret_key", columns);
    assert_eq!(left(&[read, write]), ["open", "seal"]);
    assert_eq!(left(&[read, write, seal]), ["open"]);
    assert_eq!(left(&[read, write, open]), ["seal"]);
    assert!(left(&[read, write, open, seal]).is_empty());
}
