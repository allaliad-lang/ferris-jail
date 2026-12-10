    use super::*;

    #[test]
    fn builder_accumulates_rules() {
        let policy = Policy::new("/bin/bash")
            .read("/usr")
            .write("/tmp/work")
            .env("HOME", "/tmp/work");
        assert_eq!(policy.rules.len(), 2);
        assert_eq!(policy.env.get("HOME").unwrap(), "/tmp/work");
    }
