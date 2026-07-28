// RFC 8785 JSON Canonicalization Scheme, and lowercase-hex SHA-256 over it.
//
// The B10 image pins no runtime that carries a JCS implementation - every one
// in this repository is Python, which that image does not pin - so the lab
// carries its own. Its regression proves byte equality against the Python
// canonicalizer over the committed corpus rather than over hand-written
// strings.
//
// This file is part of the EVALUATOR file set. It sees bytes only. It holds no
// structure keyed by case identity and names no outcome member.

import { createHash } from 'node:crypto';

function rejectUnpairedSurrogates(value) {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error('JCS refuses an unpaired high surrogate');
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new Error('JCS refuses an unpaired low surrogate');
    }
  }
}

// RFC 8785 section 3.2.3: member names sort by UTF-16 code unit, which is what
// JavaScript's default string comparison already does. Stating it here because
// a reviewer cannot otherwise tell the agreement from a coincidence.
function compareByUtf16CodeUnit(left, right) {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function serializeNumber(value) {
  if (!Number.isFinite(value)) {
    throw new Error('JCS refuses a non-finite number');
  }
  if (Object.is(value, -0)) return '0';
  // Every numeric literal in the pinned contract schemas and fixtures is an
  // integer inside the I-JSON exact range; ECMAScript's Number#toString
  // already produces the RFC 8785 spelling for those.
  if (!Number.isInteger(value)) {
    throw new Error('JCS in this lab accepts integers only');
  }
  if (!Number.isSafeInteger(value)) {
    throw new Error('JCS refuses an integer outside the I-JSON exact range');
  }
  return String(value);
}

function serializeString(value) {
  rejectUnpairedSurrogates(value);
  return JSON.stringify(value);
}

export function canonicalize(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') return serializeNumber(value);
  if (typeof value === 'string') return serializeString(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const names = Object.keys(value).sort(compareByUtf16CodeUnit);
    const members = names.map(
      (name) => `${serializeString(name)}:${canonicalize(value[name])}`,
    );
    return `{${members.join(',')}}`;
  }
  throw new Error(`JCS refuses a ${typeof value}`);
}

export function sha256Hex(text) {
  return createHash('sha256').update(Buffer.from(text, 'utf-8')).digest('hex');
}

export function canonicalDigest(value) {
  return sha256Hex(canonicalize(value));
}
