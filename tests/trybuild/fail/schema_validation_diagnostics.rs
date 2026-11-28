#[kastron::schema]
struct DuplicateLength {
    #[validate(length(min = 1), length(max = 8))]
    name: String,
}

#[kastron::schema]
struct DuplicateRange {
    #[validate(range(min = 1), range(max = 10))]
    count: u32,
}

#[kastron::schema]
struct HighPrecisionInvertedRange {
    #[validate(range(min = 9_007_199_254_740_993, max = 9_007_199_254_740_992))]
    precise: u64,
}

#[kastron::schema]
struct NonFiniteRange {
    #[validate(range(min = f64::NAN, max = 10.0))]
    ratio: f64,
}

#[kastron::schema]
struct SkipConflict {
    #[validate(skip, non_empty)]
    label: String,
}

#[kastron::schema]
#[serde(rename_all = "camelCase")]
struct UnsupportedContainerSerde {
    user_id: String,
}

#[kastron::schema]
struct UnsupportedFieldSerde {
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, String>,
}

fn main() {}
