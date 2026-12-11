use ferris_jail::{Backend, Jail};

fn main() {
    ferris_jail::init();

    Jail::shell("cargo check")
        .read_write(".")
        .read_execute("/usr")
        .backend(Backend::Auto)
        .run()
        .expect("Test failed");
}
