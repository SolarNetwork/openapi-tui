use anyhow::Result;
use vergen_git2::{Build, Emitter, Git2};

pub fn main() -> Result<()> {
  Emitter::default().add_instructions(&Build::all_build())?.add_instructions(&Git2::all_git())?.emit()
}
