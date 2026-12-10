//! `attacks_pq`: run every TMCP-PQ attack scenario (A12..A19) against the v1 and the TMCP-PQ
//! configuration and write `paper/data/attacks_pq.csv`.

use tmcp_eval::scenarios_pq::{run_all, scenarios, to_csv};

fn main() {
    let out: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "paper",
        "data",
        "attacks_pq.csv",
    ]
    .iter()
    .collect();
    if let Err(e) = std::fs::write(&out, to_csv(&run_all(&scenarios()))) {
        eprintln!("attacks_pq: cannot write {}: {e}", out.display());
        std::process::exit(1);
    }
}
