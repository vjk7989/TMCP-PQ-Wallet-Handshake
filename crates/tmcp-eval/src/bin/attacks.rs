//! `attacks <attacks.csv> <equivocation.csv>`: run every attack scenario at every tier and
//! write the CSV, then the log equivocation table (one row per anchor).

use tmcp_eval::harness::{run_all, write_csv};
use tmcp_eval::{scenarios_a, scenarios_b};

fn main() {
    let (Some(out), Some(eq_out)) = (std::env::args().nth(1), std::env::args().nth(2)) else {
        eprintln!("usage: attacks <attacks.csv> <equivocation.csv>");
        std::process::exit(2);
    };
    let mut scenarios = scenarios_a::scenarios();
    scenarios.extend(scenarios_b::scenarios());
    let rows = run_all(&scenarios);
    if let Err(e) = write_csv(std::path::Path::new(&out), &rows) {
        eprintln!("attacks: cannot write {out}: {e}");
        std::process::exit(1);
    }
    let eq = scenarios_b::equivocation_csv(&scenarios_b::equivocation());
    if let Err(e) = std::fs::write(&eq_out, eq) {
        eprintln!("attacks: cannot write {eq_out}: {e}");
        std::process::exit(1);
    }
}
