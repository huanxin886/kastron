use std::sync::atomic::{AtomicU64, Ordering};

/// 单条不可变合成语录记录（绝不引用任何外部线上数据）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YiyanQuote {
    pub id: u32,
    pub text: String,
    pub category: String,
    pub from: String,
    pub char_len: usize,
}

impl YiyanQuote {
    pub fn new(
        id: u32,
        text: impl Into<String>,
        category: impl Into<String>,
        from: impl Into<String>,
    ) -> Self {
        let text = text.into();
        let char_len = text.chars().count();
        Self {
            id,
            text,
            category: category.into(),
            from: from.into(),
            char_len,
        }
    }
}

/// 不可变内存语录目录。
///
/// 在热路径完全无锁读取，通过原子轮询游标做确定性分布，避免引入随机数锁竞争或写放大。
#[derive(Debug)]
pub struct YiyanCatalog {
    quotes: Vec<YiyanQuote>,
    cursor: AtomicU64,
}

impl Clone for YiyanCatalog {
    fn clone(&self) -> Self {
        Self {
            quotes: self.quotes.clone(),
            cursor: AtomicU64::new(self.cursor.load(Ordering::Relaxed)),
        }
    }
}

impl YiyanCatalog {
    pub fn from_quotes(quotes: Vec<YiyanQuote>) -> Self {
        Self {
            quotes,
            cursor: AtomicU64::new(0),
        }
    }

    /// 内置干净合成测试语录集，覆盖多种分类与短/中/长字符长度区间。
    pub fn synthetic_default() -> Self {
        Self::from_quotes(vec![
            YiyanQuote::new(
                1001,
                "守住边界，系统才能长久稳态运行。",
                "a",
                "Kastron 设计笔记",
            ),
            YiyanQuote::new(
                1002,
                "把复杂度关进模块里，把确定性留给调用方。",
                "a",
                "Kastron 设计笔记",
            ),
            YiyanQuote::new(
                1003,
                "快路径只读不写，慢路径有界可退。",
                "b",
                "2C2G 工程备忘",
            ),
            YiyanQuote::new(
                1004,
                "单写者与有界队列，是单机并发最克制的防线。",
                "b",
                "2C2G 工程备忘",
            ),
            YiyanQuote::new(
                1005,
                "热发布不是重启，而是旧租约体面离场、新快照无声接管。",
                "c",
                "热发布手记",
            ),
            YiyanQuote::new(
                1006,
                "没有预算上限的缓存，终将在深夜演变成内存雪崩。",
                "c",
                "热发布手记",
            ),
            YiyanQuote::new(1007, "山间微风起，云端代码静。", "d", "合成诗笺"),
            YiyanQuote::new(1008, "清泉石上流，明月照归舟。", "i", "合成诗笺"),
            YiyanQuote::new(1009, "慢即是稳，稳即是快。", "k", "工程格言"),
            YiyanQuote::new(
                1010,
                "可观测性的意义不在于收集更多噪声，而在于故障发生前给出足够早的信号。",
                "k",
                "工程格言",
            ),
            YiyanQuote::new(
                1011,
                "安全边界一旦默认放行，后续补丁永远只能疲于奔命。",
                "a",
                "安全第一原则",
            ),
            YiyanQuote::new(
                1012,
                "每一次优雅停机都应该像常规发布一样被高频演练，而非留待事故现场首秀。",
                "b",
                "稳定性演练记录",
            ),
        ])
    }

    pub fn len(&self) -> usize {
        self.quotes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.quotes.is_empty()
    }

    /// 按分类（支持逗号分隔多分类，如 `"a,b"`）与字符长度上下界筛选并轮询返回一条语录。
    pub fn select(
        &self,
        category_filter: Option<&str>,
        min_length: Option<usize>,
        max_length: Option<usize>,
    ) -> Option<&YiyanQuote> {
        let categories: Vec<&str> = match category_filter {
            Some(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect(),
            None => Vec::new(),
        };

        let mut matched: Vec<&YiyanQuote> = Vec::new();
        for quote in &self.quotes {
            if !categories.is_empty()
                && !categories
                    .iter()
                    .any(|cat| quote.category.eq_ignore_ascii_case(cat))
            {
                continue;
            }
            if let Some(min_len) = min_length {
                if quote.char_len < min_len {
                    continue;
                }
            }
            if let Some(max_len) = max_length {
                if quote.char_len > max_len {
                    continue;
                }
            }
            matched.push(quote);
        }

        if matched.is_empty() {
            return None;
        }
        let idx = (self.cursor.fetch_add(1, Ordering::Relaxed) as usize) % matched.len();
        Some(matched[idx])
    }
}

impl Default for YiyanCatalog {
    fn default() -> Self {
        Self::synthetic_default()
    }
}
