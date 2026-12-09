// Cross-checks the uacrypto cases against @li0ard/dstu, DSTU algorithms in
// pure TypeScript: Kupyna, Kalyna, DSTU 4145, GOST 34.311 and GOST 28147,
// the latter two under DKE No 1. li0ard keeps GOST 28147 in the dstu9311
// module: DSTU GOST 28147:2009 lapsed on 2025-12-01, replaced by DSTU 9311:2024,
// which UkrNDNC adopted in Ukrainian (order No 339 of 2024-12-30).
//
//	bun check.mjs cases.txt li0ard_sigs.txt
//
// li0ard/dstu follows the letter of DSTU 4145: the hash is a big-endian
// number and a signature is s||r, each big-endian. uacrypto and IIT read
// the hash as little-endian, so it is reversed on the way in.
import { readFileSync, writeFileSync } from "node:fs";
import {
  cfb, cmac, Dstu9311, gost3431195,
  dstu163, dstu167, dstu173, dstu179, dstu191, dstu233, dstu257, dstu307, dstu367, dstu431,
  Kalyna128, Kalyna128_256, Kalyna256, Kalyna256_512, Kalyna512,
  kupyna256, kupyna384, kupyna512,
} from "@li0ard/dstu";

const curves = [dstu163, dstu167, dstu173, dstu179, dstu191, dstu233, dstu257, dstu307, dstu367, dstu431];
const kalynas = {
  "16/16": Kalyna128, "16/32": Kalyna128_256, "32/32": Kalyna256, "32/64": Kalyna256_512, "64/64": Kalyna512,
};
const hex = (s) => (s === "-" ? Buffer.alloc(0) : Buffer.from(s, "hex"));
const str = (b) => (b.length === 0 ? "-" : Buffer.from(b).toString("hex"));
const reversed = (b) => Buffer.from(b).reverse();

const stats = new Map();
function check(what, ok, detail) {
  const c = stats.get(what) ?? [0, 0];
  c[ok ? 0 : 1]++;
  stats.set(what, c);
  if (!ok) console.error("MISMATCH", what, detail);
}

const out = [];
let emptyGost = 0;
let emptyMac = 0;
for (const line of readFileSync(process.argv[2], "utf8").split("\n")) {
  const f = line.split(" ");
  const at = line.slice(0, 60);
  switch (f[0]) {
    case "H": {
      const msg = hex(f[1]);
      // li0ard hashes no padding block for the empty message, as gost89
      // does; uacrypto, cryptonite and UAPKI hash a zero block.
      if (msg.length === 0) emptyGost++;
      else check("gost34311", str(gost3431195(msg)) === f[2], at);
      check("kupyna256", str(kupyna256(msg)) === f[3], at);
      check("kupyna384", str(kupyna384(msg)) === f[4], at);
      check("kupyna512", str(kupyna512(msg)) === f[5], at);
      break;
    }
    case "C": {
      const block = new Dstu9311(hex(f[1]));
      check("gost28147 encrypt", str(block.encrypt(hex(f[2]))) === f[3], at);
      check("gost28147 decrypt", str(block.decrypt(hex(f[3]))) === f[2], at);
      break;
    }
    case "G": {
      // GOST 28147 modes: key iv msg cfb mac32 mac64
      const block = new Dstu9311(hex(f[1]));
      const msg = hex(f[3]);
      const mode = cfb(block, hex(f[2]));
      check("gost28147 cfb encrypt", str(mode.encrypt(msg)) === f[4], at);
      check("gost28147 cfb decrypt", str(mode.decrypt(hex(f[4]))) === f[3], at);
      // li0ard MACs the empty message as one zero block; uacrypto and UAPKI
      // give the all-zero MAC.
      if (msg.length === 0) {
        emptyMac++;
        break;
      }
      check("gost28147 mac 32", str(cmac(block, 4).compute(msg)) === f[5], at);
      check("gost28147 mac 64", str(cmac(block, 8).compute(msg)) === f[6], at);
      break;
    }
    case "K": {
      // key plaintext ciphertext; the block size is the plaintext length
      const key = hex(f[1]), pt = hex(f[2]);
      const block = new kalynas[`${pt.length}/${key.length}`](key);
      const name = `kalyna ${8 * pt.length}/${8 * key.length}`;
      check(`${name} encrypt`, str(block.encrypt(pt)) === f[3], at);
      check(`${name} decrypt`, str(block.decrypt(hex(f[3]))) === f[2], at);
      break;
    }
    case "S": {
      // curve index d Q hash r s r||s
      const at = `curve ${f[1]} #${f[2]}`;
      const signer = curves[f[1]];
      const n = signer.lengths.scalarByteLength;
      const d = Buffer.from(f[3].padStart(2 * n, "0"), "hex");
      check("dstu4145 public key from d", str(signer.getPublicKey(d)) === f[4], at);
      const digest = reversed(hex(f[5]));
      const be = (s) => Buffer.from(s.padStart(2 * n, "0"), "hex");
      let ok;
      try {
        ok = signer.verify(hex(f[4]), digest, Buffer.concat([be(f[7]), be(f[6])]));
      } catch {
        ok = false;
      }
      check("dstu4145 verify Go signature", ok, at);
      const sr = signer.sign(d, digest);
      const strip = (b) => Buffer.from(b).toString("hex").replace(/^0+(?=.)/, "");
      out.push(`X li0ard ${f[1]} ${f[4]} ${f[5]} ${strip(sr.subarray(n))} ${strip(sr.subarray(0, n))}`);
      break;
    }
  }
}
writeFileSync(process.argv[3], out.map((l) => l + "\n").join(""));

let failed = false;
for (const [what, [ok, bad]] of [...stats].sort()) {
  console.log(`li0ard   ${what.padEnd(32)} ${String(ok).padStart(4)} ok ${bad} mismatch`);
  failed ||= bad > 0;
}
console.log(`li0ard   skipped ${emptyGost} empty-message GOST 34.311 cases: li0ard hashes no padding block`);
console.log(`li0ard   skipped ${emptyMac} empty-message GOST 28147 MAC cases: li0ard MACs a zero block`);
process.exit(failed ? 1 : 0);
