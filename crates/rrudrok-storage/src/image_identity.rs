//! Content identities shared by an OCI image index and a runtime-reported image reference.
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) fn manifest_digest(value: &str) -> Option<&str> {
    let hash = value.strip_prefix("sha256:")?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some(value)
}

pub(crate) fn index_manifests(bytes: &[u8]) -> BTreeSet<String> {
    let Ok(index) = serde_json::from_slice::<Value>(bytes) else {
        return BTreeSet::new();
    };
    if index["schemaVersion"] != 2
        || index
            .get("mediaType")
            .is_some_and(|ty| ty != "application/vnd.oci.image.index.v1+json")
    {
        return BTreeSet::new();
    }
    index["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|descriptor| {
            descriptor["size"].as_u64().is_some_and(|size| size > 0)
                && matches!(
                    descriptor["mediaType"].as_str(),
                    Some(
                        "application/vnd.oci.image.manifest.v1+json"
                            | "application/vnd.docker.distribution.manifest.v2+json"
                    )
                )
        })
        .filter_map(|d| manifest_digest(d["digest"].as_str()?).map(str::to_owned))
        .collect()
}
