// A syntactic prior for 1C declarations. Any literal, comment, free text,
// numeric default or malformed name sends the entire row to normal review.
fn identifier(word: &str) -> bool {
    let mut chars = word.chars();
    if !chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        || !chars.all(|c| c == '_' || c.is_alphabetic())
    {
        return false;
    }
    word.chars().filter(|c| c.is_uppercase()).count() >= 2
        || ![
            "ов", "ев", "ич", "ова", "ева", "овна", "евна", "ская", "ский", "енко",
        ]
        .iter()
        .any(|ending| word.ends_with(ending))
}
fn parameter(s: &str) -> bool {
    let arg = s
        .trim()
        .strip_prefix("знач ")
        .or_else(|| s.trim().strip_prefix("Знач "))
        .map_or(s.trim(), str::trim_start);
    match arg.split_once('=') {
        None => identifier(arg),
        Some((key, default)) => {
            identifier(key.trim_end())
                && matches!(
                    default.trim().to_lowercase().as_str(),
                    "неопределено" | "истина" | "ложь" | "null"
                )
        }
    }
}
pub fn declaration(text: &str) -> bool {
    if text.contains(['\n', '\r']) {
        return false;
    }
    let Some((keyword, tail)) = text.trim().split_once(' ') else {
        return false;
    };
    if !matches!(keyword.to_lowercase().as_str(), "функция" | "процедура") {
        return false;
    }
    let Some((name, params)) = tail.split_once('(') else {
        return false;
    };
    if !identifier(name.trim()) {
        return false;
    }
    let params = match params.split_once(')') {
        Some((params, suffix))
            if matches!(suffix.trim().to_lowercase().as_str(), "" | "экспорт") =>
        {
            params
        }
        Some(_) => return false,
        None => match params.strip_suffix(',') {
            Some(body) if !body.trim().is_empty() => body,
            None | Some(_) => return false,
        },
    };
    params.trim().is_empty() || params.split(',').all(parameter)
}
