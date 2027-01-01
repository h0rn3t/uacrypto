//! The IIT CMP lookup of ua-kep against that of uacrypto: `uakep-parity go_cmp.txt`, the file that
//! `parity cmp-gen` writes (parity/cmp.go has its format). Any difference exits with 1.
use der::Encode;
use std::{env, error::Error, fs};
use ua_kep::keys::KeyStore;

fn main() -> Result<(), Box<dyn Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: uakep-parity <go_cmp.txt>")?;
    let (mut keys, mut answer, mut want) = (Vec::new(), Vec::new(), Vec::new());
    let mut requests = 0;
    for line in fs::read_to_string(path)?.lines() {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["K", pfx, password] => keys = KeyStore::open_all(&hex::decode(pfx)?, Some(password))?,
            ["R", first, count, request] => {
                let first: usize = first.parse()?;
                let asked = keys
                    .get(first..first + count.parse::<usize>()?)
                    .ok_or("ua-kep reads fewer keys from the PKCS#12")?;
                let got = KeyStore::cmp_requests(asked)?;
                if got != [hex::decode(request)?] {
                    let got: Vec<_> = got.iter().map(hex::encode).collect();
                    return Err(format!(
                        "request for {count} keys from {first}: ua-kep {got:?}, uacrypto {request}"
                    )
                    .into());
                }
                requests += 1;
            }
            ["A", body] => answer = hex::decode(body)?,
            ["C", cert] => want.push(hex::decode(cert)?),
            _ => return Err(format!("unknown line {line:.40}").into()),
        }
    }
    let mut got = KeyStore::cmp_certificates(&answer)?
        .iter()
        .map(|c| c.to_der())
        .collect::<Result<Vec<_>, _>>()?;
    got.sort();
    want.sort();
    if requests == 0 || want.is_empty() || got != want {
        return Err(format!("{requests} requests; the answer: ua-kep reads {} certificates, uacrypto {}, or they differ", got.len(), want.len()).into());
    }
    println!(
        "CMP: ua-kep makes the same {requests} requests and reads the same {} certificates",
        got.len()
    );
    Ok(())
}
