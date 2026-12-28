use std::env;
use winelib_bindgen::Target;

const USAGE: &str = "usage: winelib-bindgen [--target x86_64|i386] --out FILE FUNCTION...";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1).peekable();
    let target = if args.next_if(|arg| arg == "--target").is_some() {
        args.next().ok_or(USAGE)?.to_str().ok_or(USAGE)?.parse()?
    } else {
        Target::default()
    };
    args.next_if(|arg| arg == "--out").ok_or(USAGE)?;
    let output = args.next().ok_or(USAGE)?;
    let mut bindings = winelib_bindgen::builder();
    args.peek().ok_or(USAGE)?;
    for name in args {
        bindings.filter(name.to_str().ok_or(USAGE)?);
    }
    bindings.target(target).output(output).write();
    Ok(())
}
