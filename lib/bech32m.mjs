const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

export const NETWORK_HRP = {
  mainnet: 'xsl',
  testnet: 'txsl',
  devnet: 'dxsl',
};

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) chk ^= GEN[i];
    }
  }
  return chk;
}

function hrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    return null;
  }
  return ret;
}

function decodeBech32m(addr) {
  if (typeof addr !== 'string' || addr.length < 8 || addr.length > 90) return null;
  const hasLower = /[a-z]/.test(addr);
  const hasUpper = /[A-Z]/.test(addr);
  if (hasLower && hasUpper) return null;

  const lower = addr.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) return null;

  const hrp = lower.slice(0, pos);
  const data = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const d = CHARSET.indexOf(lower[i]);
    if (d === -1) return null;
    data.push(d);
  }

  if (polymod(hrpExpand(hrp).concat(data)) !== BECH32M_CONST) return null;
  return { hrp, words: data.slice(0, -6) };
}

/**
 * Validates a Scruple address against the configured network (`mainnet`, `testnet`, `devnet`).
 * Supports Bech32m (`xsl1p...`/`xsl1z...`, `txsl1...`, `dxsl1...`) and legacy (`xsl1:<64-hex>`, `xsl2:<64-hex>`).
 */
export function validateScrupleAddress(rawAddress, network = 'testnet') {
  if (typeof rawAddress !== 'string') {
    return { valid: false, error: 'Address must be a string' };
  }
  const address = rawAddress.trim();
  if (!address) {
    return { valid: false, error: 'Address is required' };
  }

  const expectedHrp = NETWORK_HRP[network];
  if (!expectedHrp) {
    return { valid: false, error: `Unknown network: ${network}` };
  }

  // Legacy format: xsl1:<64-hex> or xsl2:<64-hex>
  const legacyMatch = /^xsl([12]):([0-9a-f]{64})$/i.exec(address);
  if (legacyMatch) {
    if (network !== 'mainnet') {
      return { valid: false, error: `Legacy xsl addresses are mainnet-only — use a "${expectedHrp}1..." address for ${network}` };
    }
    const version = Number(legacyMatch[1]);
    return {
      valid: true,
      normalized: `xsl${version}:${legacyMatch[2].toLowerCase()}`,
      version,
      kind: version === 1 ? 'single-sig (legacy)' : 'multisig (legacy)',
    };
  }

  const decoded = decodeBech32m(address);
  if (!decoded) {
    return { valid: false, error: 'Invalid Bech32m checksum or address format' };
  }

  if (decoded.hrp !== expectedHrp) {
    return {
      valid: false,
      error: `Wrong network prefix "${decoded.hrp}1..." — expected "${expectedHrp}1..." for ${network}`,
    };
  }

  if (decoded.words.length < 1) {
    return { valid: false, error: 'Missing address version' };
  }

  const version = decoded.words[0];
  if (version !== 1 && version !== 2) {
    return { valid: false, error: `Unsupported Scruple address version ${version}` };
  }

  const program = convertBits(decoded.words.slice(1), 5, 8, false);
  if (!program || program.length !== 32) {
    return { valid: false, error: 'Invalid 32-byte address hash payload' };
  }

  return {
    valid: true,
    normalized: address.toLowerCase(),
    version,
    kind: version === 1 ? 'single-sig' : 'multisig',
  };
}
