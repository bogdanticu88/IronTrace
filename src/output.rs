use std::io::{self, Write};

pub fn send(args: std::fmt::Arguments<'_>) {
    if let Err(e) = io::stdout().lock().write_fmt(args) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("Cannot write output: {e}");
            std::process::exit(2)
        }
    }
}

macro_rules! println {
    () => { $crate::output::send(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::output::send(format_args!("{}\n",format_args!($($arg)*))) }
}
