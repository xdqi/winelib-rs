use std::env;
use winelib_bindgen::Target;

const USAGE: &str =
    "usage: winelib-bindgen [--target x86_64|i386] [--guest32|--wow64] --out FILE NAME...";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1).peekable();
    let mut target = Target::default();
    let mut bindings = winelib_bindgen::builder();
    let mut seen_target = false;
    let mut guest = false;
    loop {
        let arg = args.next().ok_or(USAGE)?;
        if arg == "--out" {
            break;
        } else if arg == "--target" && !seen_target {
            target = args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?.parse()?;
            seen_target = true;
        } else if !guest && (arg == "--guest32" || arg == "--wow64") {
            if arg == "--wow64" {
                bindings.wow64();
            } else {
                bindings.guest32();
            }
            guest = true;
        } else {
            return Err(USAGE.into());
        }
    }
    let output = args.next().ok_or(USAGE)?;
    args.peek().ok_or(USAGE)?;
    for name in args {
        bindings.filter(name.to_str().ok_or(USAGE)?);
    }
    bindings.target(target).output(output).write();
    Ok(())
}
