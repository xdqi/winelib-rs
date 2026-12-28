use std::{env, path::Path};
use winelib_bindgen::Target;

const USAGE: &str = "usage: winelib-bindgen [--target x86_64|i386] <api-list> <output-directory>";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (target, symbols, output) = match args.as_slice() {
        [symbols, output] if symbols != "--target" => (Target::default(), symbols, output),
        [flag, target, symbols, output] if flag == "--target" => {
            (target.to_str().ok_or(USAGE)?.parse()?, symbols, output)
        }
        _ => return Err(USAGE.into()),
    };
    winelib_bindgen::generate_for_target(Path::new(symbols), Path::new(output), target)
}
