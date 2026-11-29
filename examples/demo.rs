//! A throwaway directory with the UI on http://127.0.0.1:8099/ui (admin / adminpw).
//! `cargo run --example demo`

use std::sync::Arc;
use talaan_core::{Directory, Entry, Modification, Principal};

#[tokio::main]
async fn main() {
    let tmp = tempfile::tempdir().unwrap();
    let store = talaan_store_redb::RedbStore::open(&tmp.path().join("demo.redb")).unwrap();
    let suffix = "dc=example,dc=org";
    let dir = Arc::new(
        Directory::new(
            Arc::new(store),
            vec![],
            suffix,
            "cn=admin,dc=example,dc=org",
            "adminpw",
        )
        .unwrap(),
    );
    dir.bootstrap(&[suffix.to_string()]).unwrap();
    let root = Principal::Admin("cn=admin,dc=example,dc=org".into());
    for (uid, cn) in [
        ("alice", "Alice Reyes"),
        ("bong", "Bong Dizon"),
        ("carmen", "Carmen Lim"),
    ] {
        dir.add(
            &root,
            Entry::new(format!("uid={uid},ou=people,{suffix}"))
                .with("objectClass", &["top", "inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &[cn])
                .with("sn", &[cn.split(' ').next_back().unwrap()])
                .with("mail", &[&format!("{uid}@example.org")])
                .with("userPassword", &["demo-password"]),
        )
        .unwrap();
    }
    dir.add(
        &root,
        Entry::new(format!("cn=admins,ou=groups,{suffix}"))
            .with("objectClass", &["top", "groupOfNames"])
            .with("cn", &["admins"])
            .with("member", &[&format!("uid=alice,ou=people,{suffix}")]),
    )
    .unwrap();
    dir.modify(
        &root,
        &format!("uid=bong,ou=people,{suffix}"),
        &[Modification::Replace(
            "title".into(),
            vec!["Network engineer".into()],
        )],
    )
    .unwrap();
    let app = talaan_web::router(dir, talaan_web::WebConfig::default());
    let l = tokio::net::TcpListener::bind("127.0.0.1:8099")
        .await
        .unwrap();
    println!("http://127.0.0.1:8099/ui  (admin: cn=admin,dc=example,dc=org / adminpw)");
    axum::serve(l, app).await.unwrap();
}
