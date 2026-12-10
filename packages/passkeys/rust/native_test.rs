use std::io::{self, Read};
fn main() {
    let mut value = String::new();
    io::stdin()
        .read_to_string(&mut value)
        .expect("Read test input");
    println!("{}", dovo_pass_passkeys::native::execute(&value));
}
