// Proposed test, not run.
// Add inside the existing `#[cfg(test)]` module of `crates/ipc/src/session.rs`,
// next to `a_capability_the_role_cannot_hold_is_refused_by_role_first`.
// It uses that module's `offering`, `wire`, `refusal`, and `subscribe_refusal`.
//
// Command:
//   cargo test -p heimdall-ipc --lib a_filter_the_role_cannot_hold_is_refused_by_role_first
//
// Expected with the current tree: both calls return SCHEMA_UNSUPPORTED and a
// reason of None. ADR-0006 §19.10 requires CAPABILITY_UNAVAILABLE /
// role_insufficient, effect none, and the recorder still empty.

// #[tokio::test]
// async fn a_filter_the_role_cannot_hold_is_refused_by_role_first() {
//     use heimdall_contract::envelope::reason;
//     let viewer = PairedBinding {
//         role: Role::Viewer,
//         pending: false,
//     };
//     let by_role = (
//         Code::CapabilityUnavailable,
//         Some(reason::ROLE_INSUFFICIENT.to_owned()),
//         EffectStatus::None,
//     );
//     let (mut v, asked) = offering(server_capabilities(), Some(viewer)).await;
//     let observe = wire(
//         r#"{"op":"observe","kind":"events","filter":{"types":["environment"]}}"#,
//     );
//     assert_eq!(refusal(&v.request(observe).await.unwrap()), by_role);
//     let outcome = v
//         .subscribe(
//             heimdall_contract::event::EventFilter {
//                 types: vec![heimdall_contract::event::EventType::Environment],
//                 ..Default::default()
//             },
//             None,
//         )
//         .await
//         .unwrap();
//     assert_eq!(subscribe_refusal(outcome), by_role);
//     assert_eq!(*asked.lock().unwrap(), (Vec::new(), 0), "never dispatched");
// }
