//! Spec-pq §8 ("Threats added to v1 §9") against the committed `paper/data/attacks_pq.csv`:
//! every row's id, scenario, mechanism and expected outcome per configuration equals the CSV,
//! and the CSV equals a fresh run of the scenarios, so the spec is tied to the code.

use std::path::PathBuf;
use tmcp_eval::scenarios_pq::{run_all, scenarios, to_csv};

fn read(rel: &str) -> String {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", rel]
        .iter()
        .collect();
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The cells `[id, scenario, mechanism, v1, pq]` of every data row of the §8 table, with the
/// code marks removed.
fn spec_rows() -> Vec<Vec<String>> {
    let spec = read("docs/spec-pq.md");
    let section = spec
        .split("\n## 8 ")
        .nth(1)
        .expect("spec-pq has section 8")
        .split("\n## 9 ")
        .next()
        .expect("section 8 ends at section 9");
    section
        .lines()
        .filter(|l| l.starts_with("| A"))
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().replace('`', ""))
                .collect()
        })
        .collect()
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

fn csv_rows() -> Vec<Vec<String>> {
    let csv = read("paper/data/attacks_pq.csv");
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some("id,scenario,mechanism,config,outcome,evidence")
    );
    lines.map(csv_fields).collect()
}

#[test]
fn spec_section_8_matches_the_committed_attack_table() {
    let csv = csv_rows();
    let spec = spec_rows();
    assert_eq!(spec.len(), 9, "A12..A19 with A13 and A13p");
    let mut checked = 0;
    for row in &spec {
        for (config, cell) in ["v1", "pq"].iter().zip(&row[3..5]) {
            let r = csv
                .iter()
                .find(|r| r[0] == row[0] && r[3] == *config)
                .unwrap_or_else(|| panic!("{} {config}: no row in attacks_pq.csv", row[0]));
            assert_eq!(r[1], row[1], "{} {config}: scenario", row[0]);
            assert_eq!(r[2], row[2], "{} {config}: mechanism", row[0]);
            assert!(
                cell == &r[4] || cell.split('/').any(|alt| alt == r[4]), // `flag/block`: either
                "{} {config}: spec expects {cell}, run observed {}",
                row[0],
                r[4]
            );
            checked += 1;
        }
    }
    // no scenario in the CSV without a spec row, and one row per configuration
    assert_eq!(
        csv.len(),
        checked,
        "attacks_pq.csv has rows outside spec-pq §8"
    );
}

#[test]
fn committed_csv_matches_a_fresh_run() {
    assert_eq!(
        read("paper/data/attacks_pq.csv"),
        to_csv(&run_all(&scenarios()))
    );
}

#[test]
fn csv_is_deterministic_and_na_rows_say_dash() {
    let rows = run_all(&scenarios());
    assert_eq!(to_csv(&rows), to_csv(&run_all(&scenarios())));
    for r in &rows {
        if r.4 == tmcp_eval::harness::Outcome::NotApplicable {
            assert_eq!(r.5, "-", "{} {:?}", r.0, r.3);
        } else {
            assert!(!r.5.is_empty() && r.5 != "-", "{} {:?}", r.0, r.3);
        }
    }
}

#[test]
fn committed_csv_is_lf_only_six_fields_and_one_row_per_id_and_config() {
    let raw = read("paper/data/attacks_pq.csv");
    assert!(!raw.contains('\r'), "LF line ends only");
    assert!(raw.ends_with('\n') && !raw.ends_with("\n\n"));
    let rows = csv_rows();
    assert_eq!(rows.len(), 18, "A12..A19 with A13p, x {{v1, pq}}");
    let mut seen = std::collections::HashSet::new();
    for r in &rows {
        assert_eq!(r.len(), 6, "{r:?}");
        assert!(["v1", "pq"].contains(&r[3].as_str()), "{r:?}");
        assert!(
            ["block", "flag", "pass", "n/a", "detect"].contains(&r[4].as_str()),
            "{r:?}"
        );
        assert!(seen.insert((r[0].clone(), r[3].clone())), "duplicate {r:?}");
    }
}

#[test]
fn each_scenario_alone_equals_its_rows_in_the_full_run() {
    // a scenario run on its own (no earlier scenario in the process run before it in this
    // call) gives the rows it gives inside the whole set
    let all = run_all(&scenarios());
    for s in scenarios() {
        let alone = run_all(std::slice::from_ref(&s));
        let inset: Vec<_> = all.iter().filter(|r| r.0 == s.id).cloned().collect();
        assert_eq!(to_csv(&alone), to_csv(&inset), "{}", s.id);
    }
}
