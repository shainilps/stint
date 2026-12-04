// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
pub fn parse(s: &str) -> Result<u64, String> {
    let mut total: u64 = 0;
    let mut num = String::new();
    let mut saw_unit = false;

    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 60 * 60,
            'd' => 24 * 60 * 60,
            'w' => 7 * 24 * 60 * 60,
            _ => return Err(format!("unknown unit `{c}` in `{s}`, use s/m/h/d/w")),
        };
        let n: u64 = num
            .parse()
            .map_err(|_| format!("missing number before `{c}` in `{s}`"))?;
        total += n * unit;
        num.clear();
        saw_unit = true;
    }

    if !num.is_empty() {
        return Err(format!("`{s}` needs a unit, e.g. {num}s or {num}m"));
    }
    if !saw_unit || total == 0 {
        return Err(format!("bad duration `{s}`, try 30s, 10m, 2h, 1d, 1h30m"));
    }
    Ok(total)
}

pub fn format(mut secs: u64) -> String {
    if secs == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)] {
        if secs >= size {
            out.push_str(&format!("{}{unit}", secs / size));
            secs %= size;
        }
    }
    out
}
