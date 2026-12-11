//! Splits text into the words that the lexicon is matched on.
//!
//! A word is a run of letters, a number is a run of digits (with a dot or
//! comma between two digits kept inside it, and "50 000" read as one
//! number), and every Chinese or Japanese character is a word of its own.
//! Everything else separates words. Used by the build script on the rule
//! files and at run time on unmasked text, so both are split the same way.

/// One word or number, as a byte range of the text it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    /// The word, with "ё" read as "е" so that both spellings match.
    pub(crate) text: String,
    /// First byte in the text.
    pub(crate) start: usize,
    /// One past the last byte in the text.
    pub(crate) end: usize,
    /// True for a run of digits.
    pub(crate) number: bool,
    /// A number with a currency sign next to it ("$300", "300 €", "500元").
    pub(crate) money: bool,
    /// A number followed by "%".
    pub(crate) percent: bool,
    /// A number glued to "x", "х" or "×" ("x10", "10x").
    pub(crate) mult: bool,
    /// A sentence break (a full stop, a question or exclamation mark, a
    /// semicolon, a line break) stands between this token and the one before.
    pub(crate) after_break: bool,
    /// A pause (a comma, a colon, a dash, a bracket, a quotation mark, an
    /// emoji) or a sentence break stands between this token and the one
    /// before. A negation does not reach across a pause.
    pub(crate) after_pause: bool,
}

/// Emoji and pictographs: one word each, so that rules can name them.
pub(crate) fn is_emoji(c: char) -> bool {
    matches!(c as u32, 0x1F300..=0x1FAFF | 0x2600..=0x27BF | 0x1F000..=0x1F2FF)
}

/// Chinese characters, kana and the CJK compatibility block: one word each.
pub(crate) fn is_han(c: char) -> bool {
    matches!(c as u32,
        0x3040..=0x30FF // Hiragana, Katakana
        | 0x3400..=0x4DBF // CJK Extension A
        | 0x4E00..=0x9FFF // CJK Unified Ideographs
        | 0xF900..=0xFAFF // CJK Compatibility Ideographs
        | 0x20000..=0x3134F) // CJK Extensions B to G
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_letter(c: char) -> bool {
    !is_digit(c) && !is_han(c) && !is_emoji(c) && c.is_alphanumeric()
}

/// A combining mark that belongs to the letter before it (Devanagari vowel
/// signs and the like).
fn is_mark(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x0483..=0x0489 | 0x0591..=0x05C7 | 0x0610..=0x061A | 0x064B..=0x065F | 0x0900..=0x0DFF | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
        && !c.is_alphanumeric()
}

fn is_break(c: char) -> bool {
    matches!(
        c,
        '.' | '!' | '?' | ';' | '\n' | '\r' | '\u{2026}' | '\u{3002}' | '\u{FF01}' | '\u{FF1F}' | '\u{FF1B}' | '|'
    )
}

/// Signs written next to a sum of money.
pub(crate) fn is_currency_sign(c: char) -> bool {
    matches!(
        c,
        '$' | '€'
            | '£'
            | '¥'
            | '₽'
            | '₹'
            | '₩'
            | '₺'
            | '₴'
            | '₸'
            | '₦'
            | '฿'
            | '₱'
            | '₫'
            | '₪'
            | '₿'
            | '￥'
            | '＄'
            | '元'
            | '块'
            | '円'
    )
}

/// Characters between two words that do not make a pause.
fn is_quiet(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '\'' | '\u{2019}' | '-' | '\u{2010}' | '\u{2011}' | '%' | '/')
        || is_currency_sign(c)
}

/// Does `rest` start with exactly three digits?
fn thousands(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    bytes.len() >= 3 && bytes[..3].iter().all(u8::is_ascii_digit) && !bytes.get(3).is_some_and(u8::is_ascii_digit)
}

/// Common traditional Chinese characters and their simplified forms, sorted
/// by the traditional character: rules are written in simplified Chinese,
/// and text in traditional characters is read in simplified.
const TRADITIONAL: &[(char, char)] = &[
    ('來', '来'),
    ('係', '系'),
    ('個', '个'),
    ('們', '们'),
    ('備', '备'),
    ('傭', '佣'),
    ('傳', '传'),
    ('債', '债'),
    ('價', '价'),
    ('億', '亿'),
    ('儘', '尽'),
    ('優', '优'),
    ('內', '内'),
    ('兩', '两'),
    ('冊', '册'),
    ('凍', '冻'),
    ('別', '别'),
    ('劃', '划'),
    ('劇', '剧'),
    ('動', '动'),
    ('務', '务'),
    ('勝', '胜'),
    ('勵', '励'),
    ('匯', '汇'),
    ('區', '区'),
    ('協', '协'),
    ('參', '参'),
    ('員', '员'),
    ('問', '问'),
    ('單', '单'),
    ('嗎', '吗'),
    ('嚴', '严'),
    ('圍', '围'),
    ('團', '团'),
    ('報', '报'),
    ('場', '场'),
    ('塊', '块'),
    ('墊', '垫'),
    ('壞', '坏'),
    ('夢', '梦'),
    ('媽', '妈'),
    ('學', '学'),
    ('實', '实'),
    ('審', '审'),
    ('寫', '写'),
    ('寶', '宝'),
    ('專', '专'),
    ('對', '对'),
    ('導', '导'),
    ('屬', '属'),
    ('島', '岛'),
    ('師', '师'),
    ('帳', '账'),
    ('帶', '带'),
    ('幣', '币'),
    ('幫', '帮'),
    ('幾', '几'),
    ('廣', '广'),
    ('張', '张'),
    ('後', '后'),
    ('從', '从'),
    ('愛', '爱'),
    ('態', '态'),
    ('應', '应'),
    ('懷', '怀'),
    ('戀', '恋'),
    ('戰', '战'),
    ('戲', '戏'),
    ('戶', '户'),
    ('掃', '扫'),
    ('撥', '拨'),
    ('擁', '拥'),
    ('擊', '击'),
    ('擔', '担'),
    ('據', '据'),
    ('敗', '败'),
    ('數', '数'),
    ('時', '时'),
    ('會', '会'),
    ('東', '东'),
    ('條', '条'),
    ('業', '业'),
    ('構', '构'),
    ('樂', '乐'),
    ('標', '标'),
    ('樣', '样'),
    ('機', '机'),
    ('檢', '检'),
    ('權', '权'),
    ('歡', '欢'),
    ('歷', '历'),
    ('歸', '归'),
    ('況', '况'),
    ('準', '准'),
    ('漲', '涨'),
    ('濟', '济'),
    ('灣', '湾'),
    ('為', '为'),
    ('無', '无'),
    ('熱', '热'),
    ('燈', '灯'),
    ('爭', '争'),
    ('爾', '尔'),
    ('狀', '状'),
    ('獎', '奖'),
    ('獨', '独'),
    ('獲', '获'),
    ('獻', '献'),
    ('現', '现'),
    ('瑪', '玛'),
    ('環', '环'),
    ('璽', '玺'),
    ('產', '产'),
    ('畫', '画'),
    ('異', '异'),
    ('當', '当'),
    ('療', '疗'),
    ('發', '发'),
    ('盜', '盗'),
    ('盡', '尽'),
    ('監', '监'),
    ('盤', '盘'),
    ('眾', '众'),
    ('硃', '朱'),
    ('確', '确'),
    ('碼', '码'),
    ('礎', '础'),
    ('禍', '祸'),
    ('禮', '礼'),
    ('稅', '税'),
    ('稱', '称'),
    ('穀', '谷'),
    ('穩', '稳'),
    ('窮', '穷'),
    ('竊', '窃'),
    ('競', '竞'),
    ('筆', '笔'),
    ('節', '节'),
    ('範', '范'),
    ('簡', '简'),
    ('簽', '签'),
    ('糧', '粮'),
    ('紀', '纪'),
    ('約', '约'),
    ('紅', '红'),
    ('紙', '纸'),
    ('級', '级'),
    ('細', '细'),
    ('終', '终'),
    ('組', '组'),
    ('結', '结'),
    ('絕', '绝'),
    ('絡', '络'),
    ('給', '给'),
    ('統', '统'),
    ('絲', '丝'),
    ('綁', '绑'),
    ('經', '经'),
    ('綜', '综'),
    ('綠', '绿'),
    ('維', '维'),
    ('網', '网'),
    ('緊', '紧'),
    ('線', '线'),
    ('緣', '缘'),
    ('編', '编'),
    ('練', '练'),
    ('縣', '县'),
    ('縮', '缩'),
    ('總', '总'),
    ('績', '绩'),
    ('織', '织'),
    ('繫', '系'),
    ('繼', '继'),
    ('續', '续'),
    ('罰', '罚'),
    ('罵', '骂'),
    ('罷', '罢'),
    ('羅', '罗'),
    ('習', '习'),
    ('聖', '圣'),
    ('聞', '闻'),
    ('聯', '联'),
    ('聲', '声'),
    ('職', '职'),
    ('聽', '听'),
    ('肅', '肃'),
    ('脅', '胁'),
    ('脫', '脱'),
    ('腦', '脑'),
    ('膽', '胆'),
    ('臉', '脸'),
    ('臺', '台'),
    ('與', '与'),
    ('興', '兴'),
    ('舉', '举'),
    ('舊', '旧'),
    ('艙', '舱'),
    ('艱', '艰'),
    ('莊', '庄'),
    ('華', '华'),
    ('萬', '万'),
    ('葉', '叶'),
    ('著', '着'),
    ('蓋', '盖'),
    ('藥', '药'),
    ('蘇', '苏'),
    ('蘭', '兰'),
    ('處', '处'),
    ('號', '号'),
    ('虧', '亏'),
    ('蟲', '虫'),
    ('術', '术'),
    ('衛', '卫'),
    ('衝', '冲'),
    ('裏', '里'),
    ('補', '补'),
    ('裡', '里'),
    ('製', '制'),
    ('複', '复'),
    ('襲', '袭'),
    ('見', '见'),
    ('規', '规'),
    ('視', '视'),
    ('親', '亲'),
    ('覺', '觉'),
    ('覽', '览'),
    ('觀', '观'),
    ('觸', '触'),
    ('訂', '订'),
    ('計', '计'),
    ('訊', '讯'),
    ('討', '讨'),
    ('訓', '训'),
    ('記', '记'),
    ('訪', '访'),
    ('設', '设'),
    ('許', '许'),
    ('診', '诊'),
    ('註', '注'),
    ('詐', '诈'),
    ('詞', '词'),
    ('試', '试'),
    ('話', '话'),
    ('該', '该'),
    ('詳', '详'),
    ('誇', '夸'),
    ('誌', '志'),
    ('認', '认'),
    ('語', '语'),
    ('誠', '诚'),
    ('誤', '误'),
    ('說', '说'),
    ('誰', '谁'),
    ('課', '课'),
    ('調', '调'),
    ('談', '谈'),
    ('請', '请'),
    ('論', '论'),
    ('諸', '诸'),
    ('諾', '诺'),
    ('謀', '谋'),
    ('謊', '谎'),
    ('講', '讲'),
    ('謝', '谢'),
    ('證', '证'),
    ('識', '识'),
    ('譜', '谱'),
    ('譯', '译'),
    ('議', '议'),
    ('護', '护'),
    ('讀', '读'),
    ('變', '变'),
    ('讓', '让'),
    ('讚', '赞'),
    ('豐', '丰'),
    ('豬', '猪'),
    ('貓', '猫'),
    ('貝', '贝'),
    ('負', '负'),
    ('財', '财'),
    ('貢', '贡'),
    ('貧', '贫'),
    ('貨', '货'),
    ('販', '贩'),
    ('貪', '贪'),
    ('責', '责'),
    ('貴', '贵'),
    ('買', '买'),
    ('貸', '贷'),
    ('費', '费'),
    ('貿', '贸'),
    ('賀', '贺'),
    ('資', '资'),
    ('賓', '宾'),
    ('賞', '赏'),
    ('賠', '赔'),
    ('賣', '卖'),
    ('質', '质'),
    ('賬', '账'),
    ('賴', '赖'),
    ('賺', '赚'),
    ('購', '购'),
    ('賽', '赛'),
    ('贈', '赠'),
    ('贊', '赞'),
    ('贏', '赢'),
    ('趕', '赶'),
    ('趨', '趋'),
    ('跡', '迹'),
    ('蹤', '踪'),
    ('軍', '军'),
    ('軟', '软'),
    ('較', '较'),
    ('載', '载'),
    ('輕', '轻'),
    ('輛', '辆'),
    ('輩', '辈'),
    ('輪', '轮'),
    ('輯', '辑'),
    ('輸', '输'),
    ('轉', '转'),
    ('辦', '办'),
    ('辭', '辞'),
    ('農', '农'),
    ('這', '这'),
    ('連', '连'),
    ('進', '进'),
    ('遊', '游'),
    ('運', '运'),
    ('過', '过'),
    ('達', '达'),
    ('違', '违'),
    ('遙', '遥'),
    ('遞', '递'),
    ('遠', '远'),
    ('適', '适'),
    ('遲', '迟'),
    ('選', '选'),
    ('遺', '遗'),
    ('還', '还'),
    ('邊', '边'),
    ('郵', '邮'),
    ('鄉', '乡'),
    ('鄰', '邻'),
    ('醫', '医'),
    ('釋', '释'),
    ('針', '针'),
    ('鈔', '钞'),
    ('鈴', '铃'),
    ('銀', '银'),
    ('銅', '铜'),
    ('銷', '销'),
    ('鋪', '铺'),
    ('錄', '录'),
    ('錢', '钱'),
    ('錦', '锦'),
    ('錯', '错'),
    ('錶', '表'),
    ('鍵', '键'),
    ('鍾', '钟'),
    ('鎊', '镑'),
    ('鎖', '锁'),
    ('鎮', '镇'),
    ('鏈', '链'),
    ('鏡', '镜'),
    ('鐘', '钟'),
    ('鐵', '铁'),
    ('鑽', '钻'),
    ('長', '长'),
    ('門', '门'),
    ('閃', '闪'),
    ('閉', '闭'),
    ('開', '开'),
    ('閒', '闲'),
    ('間', '间'),
    ('閣', '阁'),
    ('閱', '阅'),
    ('闆', '板'),
    ('關', '关'),
    ('陳', '陈'),
    ('陽', '阳'),
    ('隊', '队'),
    ('際', '际'),
    ('隨', '随'),
    ('險', '险'),
    ('隱', '隐'),
    ('隻', '只'),
    ('雙', '双'),
    ('雜', '杂'),
    ('雞', '鸡'),
    ('離', '离'),
    ('難', '难'),
    ('雲', '云'),
    ('電', '电'),
    ('霧', '雾'),
    ('靈', '灵'),
    ('靜', '静'),
    ('韓', '韩'),
    ('響', '响'),
    ('頁', '页'),
    ('頂', '顶'),
    ('項', '项'),
    ('順', '顺'),
    ('須', '须'),
    ('預', '预'),
    ('頓', '顿'),
    ('領', '领'),
    ('頭', '头'),
    ('頻', '频'),
    ('顆', '颗'),
    ('題', '题'),
    ('額', '额'),
    ('顏', '颜'),
    ('願', '愿'),
    ('類', '类'),
    ('顧', '顾'),
    ('顯', '显'),
    ('風', '风'),
    ('飛', '飞'),
    ('飯', '饭'),
    ('飲', '饮'),
    ('飾', '饰'),
    ('餘', '余'),
    ('館', '馆'),
    ('馬', '马'),
    ('駭', '骇'),
    ('騎', '骑'),
    ('騙', '骗'),
    ('騷', '骚'),
    ('驅', '驱'),
    ('驗', '验'),
    ('驚', '惊'),
    ('骯', '肮'),
    ('體', '体'),
    ('髮', '发'),
    ('鬆', '松'),
    ('鬥', '斗'),
    ('鬧', '闹'),
    ('魚', '鱼'),
    ('魯', '鲁'),
    ('鮮', '鲜'),
    ('鳥', '鸟'),
    ('麗', '丽'),
    ('麼', '么'),
    ('黃', '黄'),
    ('點', '点'),
    ('黨', '党'),
    ('齊', '齐'),
    ('齒', '齿'),
    ('齡', '龄'),
    ('龍', '龙'),
];

/// The simplified form of a traditional Chinese character; any other
/// character as it is.
pub(crate) fn simplified(c: char) -> char {
    TRADITIONAL
        .binary_search_by_key(&c, |&(t, _)| t)
        .map_or(c, |i| TRADITIONAL[i].1)
}

/// Folds the letters that two spellings of a word differ by.
fn fold(word: &str) -> String {
    if word.contains('ё') {
        word.replace('ё', "е")
    } else {
        word.to_owned()
    }
}

/// The first character at or after `at` that is not a space, with at most
/// one space skipped.
fn next_char(text: &str, at: usize) -> Option<char> {
    let mut chars = text[at..].chars();
    match chars.next() {
        Some(' ') | Some('\u{a0}') => chars.next(),
        other => other,
    }
}

/// The last character before `at` that is not a space, with at most one
/// space skipped.
fn prev_char(text: &str, at: usize) -> Option<char> {
    let mut chars = text[..at].chars().rev();
    match chars.next() {
        Some(' ') | Some('\u{a0}') => chars.next(),
        other => other,
    }
}

/// The words and numbers of `text`, in order. Linear in the length of the
/// text.
pub(crate) fn tokens(text: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let mut chars = text.char_indices().peekable();
    let mut broken = false;
    let mut paused = false;
    while let Some((at, c)) = chars.next() {
        if is_han(c) || is_emoji(c) {
            let end = at + c.len_utf8();
            out.push(Token {
                text: simplified(c).to_string(),
                start: at,
                end,
                number: false,
                money: false,
                percent: false,
                mult: false,
                after_break: broken,
                after_pause: broken || paused,
            });
            broken = false;
            paused = false;
        } else if is_digit(c) {
            let mut end = at + c.len_utf8();
            while let Some(&(next_at, next)) = chars.peek() {
                if is_digit(next) {
                    chars.next();
                    end = next_at + next.len_utf8();
                } else if matches!(next, '.' | ',') && text[next_at + 1..].starts_with(|d: char| d.is_ascii_digit()) {
                    chars.next();
                    end = next_at + 1;
                } else if matches!(next, ' ' | '\u{a0}' | '\u{202f}') && thousands(&text[next_at + next.len_utf8()..]) {
                    chars.next();
                    end = next_at + next.len_utf8();
                } else {
                    break;
                }
            }
            let before = prev_char(text, at);
            let after = next_char(text, end);
            let glued_before = text[..at].chars().next_back();
            let glued_after = text[end..].chars().next();
            let x = |c: Option<char>| matches!(c, Some('x' | 'х' | '×' | 'X'));
            let lone = |c: Option<char>| !c.is_some_and(char::is_alphanumeric);
            let mult = (x(glued_before) && lone(text[..at].chars().rev().nth(1)))
                || (x(glued_after) && lone(text[end..].chars().nth(1)));
            out.push(Token {
                text: text[at..end].to_owned(),
                start: at,
                end,
                number: true,
                money: before.is_some_and(is_currency_sign) || after.is_some_and(is_currency_sign),
                percent: matches!(after, Some('%' | '％')),
                mult,
                after_break: broken,
                after_pause: broken || paused,
            });
            broken = false;
            paused = false;
        } else if is_letter(c) {
            let mut end = at + c.len_utf8();
            while let Some(&(next_at, next)) = chars.peek() {
                if is_letter(next) || is_mark(next) {
                    chars.next();
                    end = next_at + next.len_utf8();
                } else {
                    break;
                }
            }
            // "R$", "US$", "C$": a currency sign, not a word.
            if end - at <= 3 && text[end..].starts_with('$') {
                continue;
            }
            out.push(Token {
                text: fold(&text[at..end]),
                start: at,
                end,
                number: false,
                money: false,
                percent: false,
                mult: false,
                after_break: broken,
                after_pause: broken || paused,
            });
            broken = false;
            paused = false;
        } else if is_break(c) {
            broken = true;
        } else if !is_quiet(c) && !is_mark(c) {
            paused = true;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        tokens(text).into_iter().map(|t| t.text).collect()
    }

    #[test]
    fn splits() {
        assert_eq!(
            words("earn $1,500/day — from home!"),
            ["earn", "1,500", "day", "from", "home"]
        );
        assert_eq!(words("日赚500元"), ["日", "赚", "500", "元"]);
        assert_eq!(words("от 50 000 ₽, 1 2"), ["от", "50 000", "1", "2"]);
        assert_eq!(words("ganhe R$300, US$ 5"), ["ganhe", "300", "5"]);
        assert_eq!(words("ещё"), ["еще"]);
        assert_eq!(words("兼職 時間"), ["兼", "职", "时", "间"]);
        assert!(words("").is_empty());
    }

    #[test]
    fn marks_numbers() {
        let t = tokens("earn $300 or 20% daily, x10 or 5x, 500元, 7 apples");
        let marks: Vec<(bool, bool, bool)> = t
            .iter()
            .filter(|t| t.number)
            .map(|t| (t.money, t.percent, t.mult))
            .collect();
        assert_eq!(
            marks,
            [
                (true, false, false),
                (false, true, false),
                (false, false, true),
                (false, false, true),
                (true, false, false),
                (false, false, false)
            ]
        );
        assert!(!tokens("rtx4090")[1].mult);
    }

    #[test]
    fn pauses() {
        let t = tokens("no experience, earn don't");
        assert!(!t[1].after_pause && t[2].after_pause && !t[4].after_pause);
        let t = tokens("no. guaranteed");
        assert!(t[1].after_break && t[1].after_pause);
    }
}
