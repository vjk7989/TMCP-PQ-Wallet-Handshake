//! Spec §9 ("Threat -> mechanism") against the committed attack tables: every row's id,
//! mechanism and expected outcome per tier equals `paper/data/attacks.csv`; the L1 rows equal
//! `paper/data/equivocation.csv`. The CSVs are checked against a fresh run by
//! `committed_csv_files_match_a_fresh_run`, so this ties the spec to the code.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", rel]
        .iter()
        .collect();
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The cells of every data row of the §9 table.
fn spec_rows() -> Vec<Vec<String>> {
    let spec = read("docs/spec.md");
    let section = spec
        .split("\n## 9 ")
        .nth(1)
        .expect("spec has section 9")
        .split("\n## 10 ")
        .next()
        .expect("section 9 ends at section 10");
    section
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|')) // the attack table only, not the matrix below it
        .filter(|l| l.starts_with("| "))
        .skip(1) // header (the separator does not start with "| ")
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().to_string())
                .collect()
        })
        .collect()
}

/// The spec's outcome words as the CSV writes them.
fn outcome(word: &str) -> &str {
    match word {
        "pass" => "passed",
        "block" => "blocked",
        "flag" => "flagged",
        other => other,
    }
}

/// Fields of a CSV row whose fields are all double-quoted with `""` escapes.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut cur)),
            (c, _) => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[test]
fn spec_section_9_matches_the_committed_attack_tables() {
    let attacks = read("paper/data/attacks.csv");
    let csv: Vec<Vec<String>> = attacks.lines().skip(1).map(csv_fields).collect();
    let mut checked = 0;
    for row in spec_rows() {
        let id = &row[0];
        if id == "L1" || id == "L1b" {
            continue; // the equivocation rows are checked against equivocation.csv
        }
        for (tier, cell) in ["plain", "lite", "full"].iter().zip(&row[3..6]) {
            let r = csv
                .iter()
                .find(|r| &r[0] == id && r[1] == *tier)
                .unwrap_or_else(|| panic!("{id} {tier}: no row in attacks.csv"));
            assert_eq!(r[2], outcome(cell), "{id} {tier}: outcome");
            assert_eq!(r[3], row[2], "{id} {tier}: mechanism");
            checked += 1;
        }
    }
    // no scenario in the CSV without a spec row
    assert_eq!(
        csv.len(),
        checked,
        "attacks.csv has rows outside spec section 9"
    );
}

/// Rows `anchor | variant | outcome | evidence` of the `equivocation.csv` table of section 9,
/// with the code marks removed from the evidence.
fn spec_matrix() -> Vec<Vec<String>> {
    let spec = read("docs/spec.md");
    let section = spec
        .split("\n## 9 ")
        .nth(1)
        .expect("spec has section 9")
        .split("\n## 10 ")
        .next()
        .expect("section 9 ends at section 10");
    let table = section
        .split("(columns `anchor,variant,outcome,evidence`):")
        .nth(1)
        .expect("spec has the equivocation.csv table");
    table
        .lines()
        .filter(|l| l.starts_with("| "))
        .skip(1) // header
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().replace('`', ""))
                .collect()
        })
        .collect()
}

fn equivocation_rows() -> Vec<Vec<String>> {
    read("paper/data/equivocation.csv")
        .lines()
        .map(csv_fields)
        .collect()
}

#[test]
fn spec_l1_matrix_equals_equivocation_csv() {
    let eq = equivocation_rows();
    assert_eq!(eq[0], ["anchor", "variant", "outcome", "evidence"]);
    assert_eq!(eq[1..], spec_matrix()[..]);
}

#[test]
fn spec_l1_rows_name_the_matrix_outcomes() {
    let rows = spec_rows();
    let eq = equivocation_rows();
    // The L1 row's LITE cell is the translog one-client variant and its FULL cell the ledger
    // f-faulty one; L1b's FULL cell is the ledger f+1-one-client variant.
    for (id, col, variant) in [
        ("L1", 4, "one-client"),
        ("L1", 5, "f-faulty"),
        ("L1b", 5, "f+1-one-client"),
    ] {
        let row = rows
            .iter()
            .find(|r| r[0] == id)
            .unwrap_or_else(|| panic!("spec has an {id} row"));
        let (anchor, word) = row[col].split_once(": ").expect("`anchor: outcome` cell");
        let r = eq
            .iter()
            .skip(1)
            .find(|r| r[0] == anchor && r[1] == variant)
            .unwrap_or_else(|| panic!("no {anchor} {variant} row in equivocation.csv"));
        let want = if word == "detect" {
            "detected"
        } else {
            outcome(word)
        };
        assert_eq!(r[2], want, "{id} {anchor} {variant}");
    }
}
