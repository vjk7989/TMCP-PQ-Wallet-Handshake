//! E3/E4: turn criterion output of `benches/msg_overhead.rs` and `benches/pq_cost.rs` into
//! `paper/data/msg_overhead_pq.csv` and `paper/data/pq_cost.csv`. Both benches must have run.
//! Usage: `bench2csv` (reads `$CARGO_TARGET_DIR/criterion`, default `target/criterion`).
//! Each bench contributes `<group>/<bench>/new/estimates.json`: the median point estimate and its
//! confidence interval, in ns.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Not `msg_overhead.csv`: that file is paper 1's.
const OUT: &str = "paper/data/msg_overhead_pq.csv";
const PQ_OUT: &str = "paper/data/pq_cost.csv";
const PQ_HEADER: &str = "bench,median_ns,ci_low_ns,ci_high_ns";
/// The benches of group `pq_cost`, in CSV order.
const PQ_BENCHES: [&str; 9] = [
    "stepup_eip712",
    "stepup_sol-ocm1",
    "stepup_sol-raw",
    "delegation_eip191",
    "composite_verify",
    "ed25519_verify",
    "composite_sign",
    "kem_encaps",
    "kem_decaps",
];
const HEADER: &str = "bench,tier,size,median_ns,ci_low_ns,ci_high_ns";
const SIZES: [&str; 3] = ["256", "4096", "65536"];
/// (criterion bench name, tier column); the `*-fullwin` benches run with a near-full replay window.
const FAMILIES: [(&str, &str); 7] = [
    ("plain", "plain"),
    ("lite", "lite"),
    ("full", "full"),
    ("lite-fullwin", "lite"),
    ("full-fullwin", "full"),
    ("lite-pq", "lite"),
    ("full-pq", "full"),
];
/// (criterion bench name under `handshake/`, tier column).
const HANDSHAKES: [(&str, &str); 6] = [
    ("lite", "lite"),
    ("full", "full"),
    ("lite_pq", "lite"),
    ("full_pq", "full"),
    ("lite_pq_composite", "lite"),
    ("full_pq_composite", "full"),
];

/// One CSV row; `size` is "-" for handshakes.
struct Row {
    bench: String,
    tier: String,
    size: String,
    median: f64,
    low: f64,
    high: f64,
}

/// (median, ci_low, ci_high) in ns from `<dir>/new/estimates.json`.
fn read_estimate(dir: &Path) -> Result<(f64, f64, f64), String> {
    let path = dir.join("new").join("estimates.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let v: Value =
        serde_json::from_str(&text).map_err(|e| format!("bad JSON in {}: {e}", path.display()))?;
    let m = &v["median"];
    let num = |x: &Value, what: &str| {
        let n = x
            .as_f64()
            .ok_or_else(|| format!("{}: missing median {what}", path.display()))?;
        if n.is_finite() && n > 0.0 {
            Ok(n)
        } else {
            Err(format!(
                "{}: median {what} is {n}, not a finite time > 0",
                path.display()
            ))
        }
    };
    Ok((
        num(&m["point_estimate"], "point_estimate")?,
        num(&m["confidence_interval"]["lower_bound"], "lower_bound")?,
        num(&m["confidence_interval"]["upper_bound"], "upper_bound")?,
    ))
}

/// Every bench of `msg_overhead.rs`, in a fixed order.
fn collect(criterion: &Path) -> Result<Vec<Row>, String> {
    if !criterion.is_dir() {
        return Err(format!(
            "{} not found: run `cargo bench -p tmcp-eval --bench msg_overhead` first",
            criterion.display()
        ));
    }
    let mut rows = Vec::new();
    for (name, tier) in FAMILIES {
        for size in SIZES {
            let (median, low, high) = read_estimate(&criterion.join("msg").join(name).join(size))?;
            rows.push(Row {
                bench: format!("msg/{name}/{size}"),
                tier: tier.into(),
                size: size.into(),
                median,
                low,
                high,
            });
        }
    }
    for (name, tier) in HANDSHAKES {
        let (median, low, high) = read_estimate(&criterion.join("handshake").join(name))?;
        rows.push(Row {
            bench: format!("handshake/{name}"),
            tier: tier.into(),
            size: "-".into(),
            median,
            low,
            high,
        });
    }
    Ok(rows)
}

/// `pq_cost.csv` text: one row per bench of `pq_cost.rs`.
fn pq_csv(criterion: &Path) -> Result<String, String> {
    let mut s = format!(
        "{PQ_HEADER}
"
    );
    for name in PQ_BENCHES {
        let (median, low, high) = read_estimate(&criterion.join("pq_cost").join(name))?;
        s.push_str(&format!(
            "pq_cost/{name},{median:.1},{low:.1},{high:.1}
"
        ));
    }
    Ok(s)
}

fn to_csv(rows: &[Row]) -> String {
    let mut s = format!("{HEADER}\n");
    for r in rows {
        s.push_str(&format!(
            "{},{},{},{:.1},{:.1},{:.1}\n",
            r.bench, r.tier, r.size, r.median, r.low, r.high
        ));
    }
    s
}

fn main() -> ExitCode {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    let criterion = target.join("criterion");
    let result = collect(&criterion)
        .map(|rows| to_csv(&rows))
        .and_then(|msg| pq_csv(&criterion).map(|pq| (msg, pq)))
        .and_then(|(msg, pq)| {
            std::fs::write(OUT, msg).map_err(|e| format!("cannot write {OUT}: {e}"))?;
            std::fs::write(PQ_OUT, pq).map_err(|e| format!("cannot write {PQ_OUT}: {e}"))
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bench2csv: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scratch dir under `$CARGO_TARGET_DIR`, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Self {
            let base =
                std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
            let p = base.join(format!("bench2csv-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_est(root: &Path, rel: &str, median: f64) {
        let d = root.join(rel).join("new");
        std::fs::create_dir_all(&d).unwrap();
        let j = format!(
            r#"{{"mean":{{"point_estimate":1.0}},"median":{{"confidence_interval":{{"confidence_level":0.95,"lower_bound":{},"upper_bound":{}}},"point_estimate":{median},"standard_error":0.1}}}}"#,
            median - 1.0,
            median + 2.0
        );
        std::fs::write(d.join("estimates.json"), j).unwrap();
    }

    fn all(root: &Path) {
        for (t, _) in FAMILIES {
            for s in SIZES {
                write_est(root, &format!("msg/{t}/{s}"), 100.0);
            }
        }
        for (i, (h, _)) in HANDSHAKES.iter().enumerate() {
            write_est(root, &format!("handshake/{h}"), 5000.0 + 4000.5 * i as f64);
        }
        for name in PQ_BENCHES {
            write_est(root, &format!("pq_cost/{name}"), 7.0);
        }
    }

    #[test]
    fn reads_median_and_interval() {
        let t = Tmp::new("read");
        write_est(&t.0, "x", 10.5);
        assert_eq!(read_estimate(&t.0.join("x")).unwrap(), (10.5, 9.5, 12.5));
    }

    #[test]
    fn missing_estimate_and_bad_json_are_errors() {
        let t = Tmp::new("bad");
        assert!(read_estimate(&t.0.join("none"))
            .unwrap_err()
            .contains("cannot read"));
        let d = t.0.join("b").join("new");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("estimates.json"), "not json").unwrap();
        assert!(read_estimate(&t.0.join("b"))
            .unwrap_err()
            .contains("bad JSON"));
        std::fs::write(d.join("estimates.json"), r#"{"median":{}}"#).unwrap();
        assert!(read_estimate(&t.0.join("b"))
            .unwrap_err()
            .contains("missing median"));
    }

    #[test]
    fn missing_criterion_dir_is_a_clear_error() {
        let t = Tmp::new("nodir");
        let e = collect(&t.0.join("criterion")).err().unwrap();
        assert!(e.contains("not found") && e.contains("cargo bench"));
    }

    #[test]
    fn one_missing_bench_is_an_error() {
        let t = Tmp::new("partial");
        all(&t.0);
        std::fs::remove_dir_all(t.0.join("handshake/full")).unwrap();
        assert!(collect(&t.0).err().unwrap().contains("handshake"));
    }

    #[test]
    fn csv_has_header_and_one_row_per_bench() {
        let t = Tmp::new("csv");
        all(&t.0);
        let csv = to_csv(&collect(&t.0).unwrap());
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 1 + 21 + 6);
        assert_eq!(lines[0], HEADER);
        assert_eq!(lines[1], "msg/plain/256,plain,256,100.0,99.0,102.0");
        assert_eq!(lines[9], "msg/full/65536,full,65536,100.0,99.0,102.0");
        assert_eq!(lines[10], "msg/lite-fullwin/256,lite,256,100.0,99.0,102.0");
        assert_eq!(
            lines[15],
            "msg/full-fullwin/65536,full,65536,100.0,99.0,102.0"
        );
        assert_eq!(lines[16], "msg/lite-pq/256,lite,256,100.0,99.0,102.0");
        assert_eq!(lines[21], "msg/full-pq/65536,full,65536,100.0,99.0,102.0");
        assert_eq!(lines[22], "handshake/lite,lite,-,5000.0,4999.0,5002.0");
        assert_eq!(lines[23], "handshake/full,full,-,9000.5,8999.5,9002.5");
        assert_eq!(
            lines[24],
            "handshake/lite_pq,lite,-,13001.0,13000.0,13003.0"
        );
        assert_eq!(
            lines[27],
            "handshake/full_pq_composite,full,-,25002.5,25001.5,25004.5"
        );
    }

    #[test]
    fn pq_csv_has_header_and_one_row_per_bench() {
        let t = Tmp::new("pq");
        all(&t.0);
        let csv = pq_csv(&t.0).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 1 + 9);
        assert_eq!(lines[0], PQ_HEADER);
        assert_eq!(lines[1], "pq_cost/stepup_eip712,7.0,6.0,9.0");
        assert_eq!(lines[9], "pq_cost/kem_decaps,7.0,6.0,9.0");
    }

    #[test]
    fn missing_pq_bench_is_an_error() {
        let t = Tmp::new("pqmiss");
        all(&t.0);
        std::fs::remove_dir_all(t.0.join("pq_cost/kem_encaps")).unwrap();
        assert!(pq_csv(&t.0).unwrap_err().contains("kem_encaps"));
    }

    // ---- test-writer edge cases (E1-E4) ----

    fn write_raw(root: &Path, rel: &str, json: &str) {
        let d = root.join(rel).join("new");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("estimates.json"), json).unwrap();
    }

    fn est_json(point: &str, low: &str, high: &str) -> String {
        format!(
            r#"{{"median":{{"confidence_interval":{{"confidence_level":0.95,"lower_bound":{low},"upper_bound":{high}}},"point_estimate":{point},"standard_error":0.1}}}}"#
        )
    }

    /// The native path of `<root>/<parts..>/new/estimates.json` (backslashes on Windows).
    fn est_path(root: &Path, parts: &[&str]) -> String {
        let mut p = root.to_path_buf();
        for part in parts {
            p = p.join(part);
        }
        p.join("new").join("estimates.json").display().to_string()
    }

    /// AC3: a missing estimates.json is an error that names its full native path, for a msg
    /// family (the hybrid one), a handshake and a pq_cost bench.
    #[test]
    fn missing_estimates_error_names_the_full_path() {
        let t = Tmp::new("misspath");
        all(&t.0);
        std::fs::remove_file(t.0.join("msg/full-pq/4096/new/estimates.json")).unwrap();
        let e = collect(&t.0).err().unwrap();
        assert!(
            e.contains(&est_path(&t.0, &["msg", "full-pq", "4096"])),
            "{e}"
        );

        let t = Tmp::new("misshs");
        all(&t.0);
        std::fs::remove_dir_all(t.0.join("handshake/full_pq_composite")).unwrap();
        let e = collect(&t.0).err().unwrap();
        assert!(
            e.contains(&est_path(&t.0, &["handshake", "full_pq_composite"])),
            "{e}"
        );

        let t = Tmp::new("misspq");
        all(&t.0);
        std::fs::remove_file(t.0.join("pq_cost/kem_decaps/new/estimates.json")).unwrap();
        let e = pq_csv(&t.0).unwrap_err();
        assert!(
            e.contains(&est_path(&t.0, &["pq_cost", "kem_decaps"])),
            "{e}"
        );
    }

    /// Empty input: an existing but empty criterion dir is an error naming the first bench, not
    /// an empty CSV; the same for pq_csv.
    #[test]
    fn empty_criterion_dir_is_an_error() {
        let t = Tmp::new("empty");
        let e = collect(&t.0).err().unwrap();
        assert!(e.contains(&est_path(&t.0, &["msg", "plain", "256"])), "{e}");
        let e = pq_csv(&t.0).unwrap_err();
        assert!(
            e.contains(&est_path(&t.0, &["pq_cost", "stepup_eip712"])),
            "{e}"
        );
    }

    /// Empty input: an empty or `null` estimates.json is an error, never a zero row.
    #[test]
    fn empty_or_null_estimates_file_is_an_error() {
        let t = Tmp::new("emptyfile");
        for body in ["", "null", "{}", r#"{"median":null}"#] {
            write_raw(&t.0, "x", body);
            let e = read_estimate(&t.0.join("x")).unwrap_err();
            assert!(e.contains(&est_path(&t.0, &["x"])), "{body:?}: {e}");
        }
    }

    /// AC3: a malformed median (string, null, missing bound) is an error naming the field,
    /// not a silent zero.
    #[test]
    fn malformed_median_fields_are_errors_not_zeros() {
        let t = Tmp::new("malformed");
        for (body, field) in [
            (est_json(r#""12.0""#, "1.0", "2.0"), "point_estimate"),
            (est_json("null", "1.0", "2.0"), "point_estimate"),
            (est_json("12.0", "null", "2.0"), "lower_bound"),
            (est_json("12.0", "1.0", r#""x""#), "upper_bound"),
            (
                r#"{"median":{"point_estimate":12.0}}"#.to_string(),
                "lower_bound",
            ),
        ] {
            write_raw(&t.0, "x", &body);
            let e = read_estimate(&t.0.join("x")).unwrap_err();
            assert!(e.contains(field), "{body}: {e}");
        }
    }

    /// AC3: a NaN median is an error, whether written as a bare token (invalid JSON), as a
    /// string, or as an out-of-range number.
    #[test]
    fn nan_or_infinite_median_is_an_error() {
        let t = Tmp::new("nan");
        for point in ["NaN", r#""NaN""#, "1e400", "-1e400", "Infinity"] {
            write_raw(&t.0, "x", &est_json(point, "1.0", "2.0"));
            assert!(
                read_estimate(&t.0.join("x")).is_err(),
                "median {point} must be an error"
            );
        }
    }

    /// AC3: a negative median (or bound) is not a time: an error, not a row.
    #[test]
    fn negative_median_is_an_error() {
        let t = Tmp::new("neg");
        write_raw(&t.0, "x", &est_json("-5.0", "-6.0", "-4.0"));
        assert!(
            read_estimate(&t.0.join("x")).is_err(),
            "negative median accepted: {:?}",
            read_estimate(&t.0.join("x"))
        );
        write_raw(&t.0, "y", &est_json("5.0", "-1.0", "6.0"));
        assert!(
            read_estimate(&t.0.join("y")).is_err(),
            "negative lower bound accepted: {:?}",
            read_estimate(&t.0.join("y"))
        );
    }

    /// Boundary: a valid tiny and a valid huge median both pass and keep one decimal.
    #[test]
    fn small_and_large_medians_are_kept() {
        let t = Tmp::new("bounds");
        write_raw(&t.0, "x", &est_json("0.04", "0.01", "0.06"));
        assert_eq!(read_estimate(&t.0.join("x")).unwrap(), (0.04, 0.01, 0.06));
        write_raw(&t.0, "y", &est_json("1e12", "9.9e11", "1.1e12"));
        assert_eq!(read_estimate(&t.0.join("y")).unwrap().0, 1e12);
    }

    /// AC3: both families and every handshake config are read; nothing else.
    #[test]
    fn classical_and_hybrid_families_and_six_handshakes() {
        let names: Vec<&str> = FAMILIES.iter().map(|f| f.0).collect();
        for f in ["plain", "lite", "full", "lite-pq", "full-pq"] {
            assert!(names.contains(&f), "{f}");
        }
        let t = Tmp::new("fams");
        all(&t.0);
        let rows = collect(&t.0).unwrap();
        let hs: Vec<&str> = rows
            .iter()
            .filter(|r| r.size == "-")
            .map(|r| r.bench.as_str())
            .collect();
        assert_eq!(
            hs,
            [
                "handshake/lite",
                "handshake/full",
                "handshake/lite_pq",
                "handshake/full_pq",
                "handshake/lite_pq_composite",
                "handshake/full_pq_composite"
            ]
        );
        assert!(rows.iter().all(|r| r.median > 0.0));
    }

    /// AC3: by default bench2csv must not overwrite paper 1 data. `paper/data/msg_overhead.csv`
    /// was imported from tmcp@8e7f399 (paper 1: 5 families, 2 handshakes, no `-pq` rows).
    #[test]
    fn default_outputs_do_not_overwrite_paper1_data() {
        assert_ne!(
            OUT, "paper/data/msg_overhead.csv",
            "paper 1 file is the default output"
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for out in [OUT, PQ_OUT] {
            let existing = root.join(out);
            if let Ok(text) = std::fs::read_to_string(&existing) {
                assert!(
                    text.contains("-pq/") || text.starts_with(PQ_HEADER),
                    "default output {out} would overwrite paper 1 data at {}",
                    existing.display()
                );
            }
        }
    }
}
