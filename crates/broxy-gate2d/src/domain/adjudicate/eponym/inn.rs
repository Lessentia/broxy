//! Small local exact-match vocabulary of generic pharmacological substances and galenic
//! modifiers, strictly scoped to verified single-line dosage-table rows
//! (`<exact substance> [exact galenic modifiers] 0,<digits> <unit> <ints>`).
//! Uses ZERO suffix guessing and ZERO partial-hyphen prefix matching; never applied globally.

/// Exact lowercase (`ё -> е`) single-word or hyphenated generic pharmacological substance names
/// permitted ONLY as the leading substance of a verified dosage-table row.
const EXACT_DOSAGE_SUBSTANCES: &[&str] = &[
    "азатиоприн",
    "азитромицин",
    "аллопуринол",
    "альбумин",
    "амброксол",
    "амиодарон",
    "амитриптилин",
    "амлодипин",
    "амоксициллин",
    "ампициллин",
    "аспирин",
    "аторвастатин",
    "ацетилцистеин",
    "ацикловир",
    "беклометазон",
    "бисопролол",
    "будесонид",
    "валацикловир",
    "валсартан",
    "варфарин",
    "верапамил",
    "габапентин",
    "галоперидол",
    "гепарин",
    "гидрокортизон",
    "гидрохлоротиазид",
    "глибенкламид",
    "гликлазид",
    "глюкагон",
    "глюкоза",
    "дапаглифлозин",
    "дексаметазон",
    "декстроза",
    "дигоксин",
    "диклофенак",
    "доксициклин",
    "дротаверин",
    "дулоксетин",
    "изониазид",
    "ибупрофен",
    "индапамид",
    "инсулин",
    "инсулин-изофан",
    "карбамазепин",
    "карбидопа",
    "карведилол",
    "кетопрофен",
    "кетотифен",
    "кларитромицин",
    "клемастин",
    "клопидогрел",
    "колекальциферол",
    "колхицин",
    "лактулоза",
    "ламотриджин",
    "леветирацетам",
    "леводопа",
    "левотироксин",
    "левофлоксацин",
    "лидокаин",
    "лизиноприл",
    "лираглутид",
    "лозартан",
    "лоперамид",
    "лоратадин",
    "макрогол",
    "маннитол",
    "мелоксикам",
    "метформин",
    "метилпреднизолон",
    "метопролол",
    "метотрексат",
    "метронидазол",
    "мометазон",
    "монтелукаст",
    "надропарин",
    "нифедипин",
    "окскарбазепин",
    "омепразол",
    "осельтамивир",
    "панкреатин",
    "пантопразол",
    "парацетамол",
    "периндоприл",
    "пиразинамид",
    "пиридоксин",
    "преднизолон",
    "прегабалин",
    "рамиприл",
    "рибофлавин",
    "ривароксабан",
    "рифампицин",
    "розувастатин",
    "сальбутамол",
    "семаглутид",
    "симвастатин",
    "ситаглиптин",
    "спиронолактон",
    "такролимус",
    "тапентадол",
    "тиамин",
    "топирамат",
    "трамадол",
    "фамотидин",
    "фенобарбитал",
    "флуконазол",
    "флуоксетин",
    "флутиказон",
    "фосфомицин",
    "фуросемид",
    "хлоргексидин",
    "хлоропирамин",
    "цетиризин",
    "цефтриаксон",
    "цианокобаламин",
    "циклоспорин",
    "ципрофлоксацин",
    "эмпаглифлозин",
    "эналаприл",
    "эноксапарин",
    "этамбутол",
];

/// Exact lowercase galenic/analogue modifier tokens permitted after an exact substance name
/// (e.g. `Инсулин лизпро`, `Инсулин-изофан [человеческий генно-инженерный]`).
const EXACT_GALENIC_MODIFIERS: &[&str] = &[
    "лизпро",
    "аспарт",
    "глулизин",
    "детемир",
    "гларгин",
    "деглудек",
    "растворимый",
    "двухфазный",
    "изофан",
    "[человеческий",
    "человеческий",
    "генно-инженерный]",
    "генно-инженерный",
    "биосинтетический]",
    "биосинтетический",
    "[свиной",
    "монокомпонентный]",
    "натрия",
    "калия",
    "кальция",
    "гидрохлорид",
    "сульфат",
    "фосфат",
    "малеат",
    "тартрат",
    "сукцинат",
    "фумарат",
    "мезилат",
    "дигидрат",
    "моногидрат",
];

/// Exact full multi-word dosage-table phrases (acids, chemical salts, biological factors).
/// Every word before the frequency column must match the complete phrase exactly.
const EXACT_MULTIWORD_PHRASES: &[&[&str]] = &[
    &["ацетилсалициловая", "кислота"],
    &["вальпроевая", "кислота"],
    &["фолиевая", "кислота"],
    &["аскорбиновая", "кислота"],
    &["никотиновая", "кислота"],
    &["урсодезоксихолевая", "кислота"],
    &["аминокапроновая", "кислота"],
    &["транексамовая", "кислота"],
    &["тиоктовая", "кислота"],
    &["алендроновая", "кислота"],
    &["золедроновая", "кислота"],
    &["натрия", "хлорид"],
    &["калия", "хлорид"],
    &["кальция", "глюконат"],
    &["магния", "сульфат"],
    &["ипратропия", "бромид"],
    &["тиотропия", "бромид"],
    &["микофенолата", "мофетил"],
    &["фактор", "роста", "эпидермальный"],
    &["фактор", "роста", "фибробластов"],
    &["фактор", "роста", "эндотелия", "сосудов"],
    &["фактор", "свертывания", "крови"],
];

fn fold_ru_word(word: &str) -> String {
    word.to_lowercase().replace('ё', "е")
}

fn has_interior_uppercase(word: &str) -> bool {
    word.chars().skip(1).any(char::is_uppercase)
}

/// Returns `true` ONLY when EVERY token in `before_freq` before the dosage column matches
/// an exact generic pharmacological substance (with optional exact lowercase galenic modifiers)
/// or an exact complete multi-word phrase. Zero suffix guessing; rejects `Шабалин`, `Инсулин-Иванов`,
/// bare `Фактор`, or any unrecognized modifier.
pub(super) fn is_dosage_table_substance_phrase(before_freq: &[&str]) -> bool {
    let Some((&first, rest)) = before_freq.split_first() else {
        return false;
    };
    if has_interior_uppercase(first) {
        return false;
    }
    if rest.iter().any(|w| w.chars().any(char::is_uppercase)) {
        return false;
    }
    let folded: Vec<String> = before_freq.iter().copied().map(fold_ru_word).collect();
    if EXACT_MULTIWORD_PHRASES.iter().any(|phrase| {
        phrase.len() == folded.len()
            && phrase
                .iter()
                .zip(&folded)
                .all(|(&expected, actual)| actual.as_str() == expected)
    }) {
        return true;
    }
    let Some(first_low) = folded.first() else {
        return false;
    };
    EXACT_DOSAGE_SUBSTANCES.contains(&first_low.as_str())
        && folded
            .get(1..)
            .unwrap_or(&[])
            .iter()
            .all(|m| EXACT_GALENIC_MODIFIERS.contains(&m.as_str()))
}
