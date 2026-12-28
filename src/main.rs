fn main() {
    if let Err(err) = shipit::run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
