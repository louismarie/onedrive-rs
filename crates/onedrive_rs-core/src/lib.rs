#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncState {
    pub baseline: BTreeMap<String, String>,
    pub local: BTreeMap<String, String>,
    pub remote: BTreeMap<String, String>,
}

pub fn plan_sync(state: &SyncState) -> Vec<String> {
    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(state.baseline.keys());
    paths.extend(state.local.keys());
    paths.extend(state.remote.keys());

    let mut actions = Vec::new();
    for p in paths {
        let b = state.baseline.get(p);
        let l = state.local.get(p);
        let r = state.remote.get(p);
        if l == r {
            continue;
        }
        match (b, l, r) {
            (None, Some(_), None) => actions.push(format!("upload:{p}")),
            (None, None, Some(_)) => actions.push(format!("download:{p}")),
            (Some(bv), Some(lv), Some(rv)) if lv == bv && rv != bv => {
                actions.push(format!("download:{p}"))
            }
            (Some(bv), Some(lv), Some(rv)) if rv == bv && lv != bv => {
                actions.push(format!("upload:{p}"))
            }
            (Some(_), Some(_), Some(_)) | (None, Some(_), Some(_)) => {
                actions.push(format!("conflict:{p}"))
            }
            (Some(bv), None, Some(rv)) if rv == bv => actions.push(format!("delete_remote:{p}")),
            (Some(bv), Some(lv), None) if lv == bv => actions.push(format!("delete_local:{p}")),
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {
                actions.push(format!("conflict:{p}"))
            }
            (Some(_), None, None) | (None, None, None) => {}
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn divergent_edits_never_delete_silently(
            b in "[a-z]{1,4}",
            l in "[a-z]{1,4}",
            r in "[a-z]{1,4}"
        ) {
            prop_assume!(l != b && r != b && l != r);
            let mut st = SyncState { baseline: BTreeMap::new(), local: BTreeMap::new(), remote: BTreeMap::new() };
            st.baseline.insert("f.txt".into(), b);
            st.local.insert("f.txt".into(), l);
            st.remote.insert("f.txt".into(), r);
            let acts = plan_sync(&st);
            prop_assert_eq!(acts, vec!["conflict:f.txt"]);
        }
    }
}
