use kastron::{ApiOk, KastronApp, KastronSchema, KastronValidate, ValidatedJson};

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct LeafRule {
    #[validate(length(min = 2, max = 16))]
    #[schema(example = "ok")]
    pub code: String,
}

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct RecursiveTreeNode {
    #[validate(non_empty)]
    #[schema(example = "root")]
    pub label: String,
    pub children: Vec<RecursiveTreeNode>,
    pub next: Option<Box<RecursiveTreeNode>>,
}

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct FieldCfgAndSkipPayload {
    #[cfg_attr(all(), validate(length(min = 2, max = 16)))]
    #[cfg_attr(any(), validate(length(min = 99, max = 100)))]
    #[cfg_attr(all(), schema(example = "active", description = "Active field"))]
    pub title: String,

    #[cfg(any())]
    #[validate(length(min = 1))]
    #[schema(example = "pruned")]
    pub pruned_only: NonExistentPrunedType,

    #[validate(skip)]
    pub raw_leaf: LeafRule,

    #[validate(range(min = -170_141_183_460_469_231_731_687_303_715_884_105_728, max = 42))]
    pub big_signed: i128,

    #[validate(range(min = 1, max = 340_282_366_920_938_463_463_374_607_431_768_211_455))]
    pub big_unsigned: u128,
}

#[kastron::post(
    "/hygiene",
    access = "public",
    request_schema_validated = FieldCfgAndSkipPayload,
    response_schema = RecursiveTreeNode,
)]
pub async fn __kastron_spec(
    ValidatedJson(input): ValidatedJson<FieldCfgAndSkipPayload>,
) -> ApiOk<RecursiveTreeNode> {
    ApiOk::new(RecursiveTreeNode {
        label: input.title,
        children: Vec::new(),
        next: None,
    })
}

fn main() {
    let schema = <RecursiveTreeNode as KastronSchema>::json_schema();
    assert!(schema.get("$defs").is_some());
    assert!(<FieldCfgAndSkipPayload as KastronSchema>::json_schema().is_object());
    let sample = FieldCfgAndSkipPayload {
        title: "ok".to_owned(),
        raw_leaf: LeafRule {
            code: "x".to_owned(),
        },
        big_signed: 0,
        big_unsigned: 1,
    };
    assert!(sample.validate().is_ok());

    let app = KastronApp::builder()
        .route_entry(__kastron_spec_route())
        .build()
        .expect("hygiene route builds");
    assert_eq!(app.routes().len(), 1);
}
