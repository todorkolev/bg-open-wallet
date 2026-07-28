// The repository-owned deterministic JSON Schema 2020-12 subset, and the
// intended-branch selection that keeps a negative path observable.
//
// This is a port of scripts/contracts/foundation.py::_validate_schema_instance
// and ::_contract_case_schema_branch. The diagnostics are load-bearing: they
// are the rejection detail the lab derives, so the spelling and the ORDER of
// the checks both matter and are asserted against the Python implementation
// over the whole committed corpus.
//
// This file is part of the EVALUATOR file set. Everything it reads arrives as
// an argument: an instance, a schema and a target selector. It holds no
// structure keyed by case identity and names no outcome member.

import { canonicalize } from './jcs.mjs';

export class SchemaViolation extends Error {}

function jsonType(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'boolean') return 'boolean';
  if (typeof value === 'number') {
    // Python distinguishes int from float by type identity, and the subset
    // compares `type(instance) is type(const)`. Every numeric literal in the
    // pinned schemas is an integer, so carrying the distinction keeps the two
    // implementations equivalent rather than accidentally agreeing.
    return Number.isInteger(value) ? 'integer' : 'number';
  }
  if (typeof value === 'string') return 'string';
  if (typeof value === 'object') return 'object';
  return 'unsupported';
}

function sameJsonTypeAndValue(left, right) {
  if (jsonType(left) !== jsonType(right)) return false;
  return canonicalize(left) === canonicalize(right);
}

function declaredTypeMatches(instance, expected) {
  const actual = jsonType(instance);
  if (expected === 'number') return actual === 'number' || actual === 'integer';
  if (expected === 'integer') return actual === 'integer';
  return actual === expected;
}

export function validateInstance(instance, schema, path = '$') {
  if (Object.hasOwn(schema, 'const') && !sameJsonTypeAndValue(instance, schema.const)) {
    throw new SchemaViolation(`schema const mismatch at ${path}`);
  }
  if (
    Object.hasOwn(schema, 'enum') &&
    !schema.enum.some((candidate) => sameJsonTypeAndValue(instance, candidate))
  ) {
    throw new SchemaViolation(`schema enum mismatch at ${path}`);
  }
  if (Object.hasOwn(schema, 'oneOf')) {
    let accepted = 0;
    for (const branch of schema.oneOf) {
      try {
        validateInstance(instance, branch, path);
      } catch (error) {
        if (error instanceof SchemaViolation) continue;
        throw error;
      }
      accepted += 1;
    }
    if (accepted !== 1) {
      throw new SchemaViolation(`schema oneOf matched ${accepted} branches at ${path}`);
    }
  }
  const expectedType = Object.hasOwn(schema, 'type') ? schema.type : undefined;
  if (expectedType !== undefined && !declaredTypeMatches(instance, expectedType)) {
    throw new SchemaViolation(`schema type mismatch at ${path}: expected ${expectedType}`);
  }
  if (typeof instance === 'string') {
    const minLength = Object.hasOwn(schema, 'minLength') ? schema.minLength : 0;
    // Python measures a string in code points; JavaScript's length counts
    // UTF-16 code units, which differ above the BMP.
    const codePoints = [...instance].length;
    if (codePoints < minLength) {
      throw new SchemaViolation(`schema minLength mismatch at ${path}`);
    }
    if (Object.hasOwn(schema, 'maxLength') && codePoints > schema.maxLength) {
      throw new SchemaViolation(`schema maxLength mismatch at ${path}`);
    }
    if (Object.hasOwn(schema, 'pattern') && new RegExp(schema.pattern, 'u').test(instance) === false) {
      throw new SchemaViolation(`schema pattern mismatch at ${path}`);
    }
  }
  if (typeof instance === 'number') {
    if (Object.hasOwn(schema, 'minimum') && instance < schema.minimum) {
      throw new SchemaViolation(`schema minimum mismatch at ${path}`);
    }
    if (Object.hasOwn(schema, 'maximum') && instance > schema.maximum) {
      throw new SchemaViolation(`schema maximum mismatch at ${path}`);
    }
  }
  if (jsonType(instance) === 'object' && expectedType === 'object') {
    const properties = schema.properties;
    const present = Object.keys(instance);
    const missing = schema.required.filter((name) => !Object.hasOwn(instance, name)).sort();
    const extra = present.filter((name) => !Object.hasOwn(properties, name)).sort();
    if (missing.length > 0) {
      throw new SchemaViolation(
        `schema missing required properties at ${path}: ${formatNameList(missing)}`,
      );
    }
    if (extra.length > 0) {
      throw new SchemaViolation(
        `schema additional properties at ${path}: ${formatNameList(extra)}`,
      );
    }
    for (const name of present) {
      validateInstance(instance[name], properties[name], `${path}.${name}`);
    }
  }
  if (Array.isArray(instance) && expectedType === 'array') {
    const minItems = Object.hasOwn(schema, 'minItems') ? schema.minItems : 0;
    if (instance.length < minItems) {
      throw new SchemaViolation(`schema minItems mismatch at ${path}`);
    }
    if (Object.hasOwn(schema, 'maxItems') && instance.length > schema.maxItems) {
      throw new SchemaViolation(`schema maxItems mismatch at ${path}`);
    }
    if (schema.uniqueItems) {
      const seen = new Set(instance.map((item) => canonicalize(item)));
      if (seen.size !== instance.length) {
        throw new SchemaViolation(`schema uniqueItems mismatch at ${path}`);
      }
    }
    for (let index = 0; index < instance.length; index += 1) {
      validateInstance(instance[index], schema.items, `${path}[${index}]`);
    }
  }
}

// Python renders a sorted list of names as its repr, e.g. ['a', 'b'].
function formatNameList(names) {
  return `[${names.map((name) => `'${name}'`).join(', ')}]`;
}

// Selecting by the immutable discriminator lets a mutated message report the
// exact failing field instead of collapsing to "oneOf matched 0 branches".
// The discriminator is read from the instance, never from a case label.
const BRANCH_DISCRIMINATORS = {
  WIRE: ['message_type', 'operation'],
  ERROR: ['code'],
  STATE: ['transition', 'machine_name'],
};

export function selectIntendedBranch(schema, target, instance) {
  const branches = schema.oneOf;
  if (!Array.isArray(branches)) return schema;
  const fields = BRANCH_DISCRIMINATORS[target];
  if (fields === undefined) return schema;
  for (const field of fields) {
    const value = instance?.[field];
    if (value === undefined || value === null) continue;
    const matches = branches.filter(
      (branch) => branch?.properties?.[field]?.const === value,
    );
    if (matches.length === 1) return matches[0];
  }
  throw new SchemaViolation(`cannot select intended ${target} schema branch`);
}
