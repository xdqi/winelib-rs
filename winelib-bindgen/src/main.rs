use std::{env, path::Path};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [symbols, output] = args.as_slice() else {
        return Err("usage: winelib-bindgen <api-list> <output-directory>".into());
    };
    winelib_bindgen::generate(Path::new(symbols), Path::new(output))
}
