import assert from "node:assert/strict";
import test from "node:test";
import { walletQrSvg } from "../static/app.js";
import { renderWaiting } from "../src/render.ts";
import { ENGAGEMENT, REQUEST_ID } from "./portal-fixture.ts";

const formatsL = [0x77c4, 0x72f3, 0x7daa, 0x789d, 0x662f, 0x6318, 0x6c41, 0x6976];
const formatCoordinates = [
  [0, 8], [1, 8], [2, 8], [3, 8], [4, 8], [5, 8], [7, 8], [8, 8],
  [8, 7], [8, 5], [8, 4], [8, 3], [8, 2], [8, 1], [8, 0],
];
// Decoder fixtures are the published symbol layouts for the two tested versions.
const layouts = {
  9: { centers: [6, 26, 46], messageLengths: [116, 116], parity: 30 },
  16: { centers: [6, 26, 50, 74], messageLengths: [98, 98, 98, 98, 98, 99], parity: 24 },
};

function assertParity(block: number[], parity: number) {
  const powers = [1];
  for (let i = 1; i < 255; i++) {
    const doubled = 2 * powers[i - 1];
    powers.push(doubled < 256 ? doubled : doubled ^ 285);
  }
  const logarithms = new Map(powers.map((value, index) => [value, index]));
  for (let root = 0; root < parity; root++) {
    let syndrome = 0;
    for (const byte of block) {
      if (syndrome) syndrome = powers[(logarithms.get(syndrome)! + root) % 255];
      syndrome ^= byte;
    }
    assert.equal(syndrome, 0, "Reed–Solomon syndrome");
  }
}

function decodeSvg(svg: string): Buffer {
  const size = Number(/viewBox="0 0 (\d+) \1"/.exec(svg)?.[1]) - 8;
  const version = (size - 17) / 4;
  const layout = layouts[version as keyof typeof layouts];
  assert.ok(layout);
  assert.match(svg, new RegExp(`<rect width="${size + 8}" height="${size + 8}" fill="#fff"/>`));
  assert.match(svg, /shape-rendering="crispEdges" role="img" aria-label="[^"]+"/);
  const modules = new Set<string>();
  for (const [, x, y] of svg.matchAll(/M(\d+) (\d+)h1v1h-1z/g)) {
    assert.ok(+x >= 4 && +x < size + 4 && +y >= 4 && +y < size + 4, "quiet zone");
    modules.add(`${+y - 4},${+x - 4}`);
  }
  const at = (row: number, col: number) => Number(modules.has(`${row},${col}`));
  const format = formatCoordinates.reduce((word, [r, c], bit) => word + (at(r, c) << bit), 0);
  const mask = formatsL.indexOf(format);
  assert.notEqual(mask, -1);
  const { centers, messageLengths, parity } = layout;
  const edge = centers.at(-1)!;
  const alignments = centers.flatMap((r) => centers.map((c) => [r, c]))
    .filter(([r, c]) => !((r === 6 && [6, edge].includes(c)) || (r === edge && c === 6)));
  const reserved = (r: number, c: number) =>
    r === 6 || c === 6 || (r <= 8 && (c <= 8 || c >= size - 8)) ||
    (r >= size - 8 && c <= 8) ||
    (r < 6 && c >= size - 11) || (r >= size - 11 && c < 6) ||
    alignments.some(([y, x]) => Math.abs(r - y) <= 2 && Math.abs(c - x) <= 2);

  const payload = [];
  const columns = Array.from({ length: size }, (_, i) => size - i - 1).filter((c) => c !== 6);
  for (let i = 0; i < columns.length; i += 2) {
    for (let offset = 0; offset < size; offset++) {
      const row = i % 4 === 0 ? size - offset - 1 : offset;
      for (const col of columns.slice(i, i + 2)) {
        if (reserved(row, col)) continue;
        const product = row * col;
        const predicates = [(row + col) % 2, row % 2, col % 3, (row + col) % 3,
          (Math.trunc(row / 2) + Math.trunc(col / 3)) % 2, product % 2 + product % 3,
          (product % 2 + product % 3) % 2, ((row + col) % 2 + product % 3) % 2];
        payload.push(at(row, col) ^ Number(predicates[mask] === 0));
      }
    }
  }

  let cursor = 0;
  const readWord = () => {
    const bits = payload.slice(cursor, cursor += 8);
    assert.equal(bits.length, 8);
    return parseInt(bits.join(""), 2);
  };
  const blocks = messageLengths.map(() => [] as number[]);
  for (let i = 0; i < Math.max(...messageLengths); i++) {
    blocks.forEach((block, index) => { if (i < messageLengths[index]) block.push(readWord()); });
  }
  for (let i = 0; i < parity; i++) blocks.forEach((block) => block.push(readWord()));
  blocks.forEach((block) => assertParity(block, parity));
  const data = blocks.flatMap((block, index) => block.slice(0, messageLengths[index]))
    .map((byte) => byte.toString(2).padStart(8, "0")).join("");
  assert.equal(data.slice(0, 4), "0100", "byte mode");
  const header = version < 10 ? 12 : 20;
  const length = parseInt(data.slice(4, header), 2);
  return Buffer.from(Array.from({ length }, (_, i) => parseInt(data.slice(header + 8 * i, header + 8 * (i + 1)), 2)));
}

test("an independent matrix decoder recovers the original OpenID4VP bytes from both QR render paths", () => {
  for (const engagement of [ENGAGEMENT, ENGAGEMENT + "&state=" + "Ab_-2".repeat(69)]) {
    const expected = Buffer.from(engagement, "utf8");
    assert.deepEqual(decodeSvg(walletQrSvg(engagement, "Wallet QR code")), expected);
    const waiting = renderWaiting({ reference: REQUEST_ID, expiresAt: Date.now() + 30_000, engagement }, "bg");
    assert.deepEqual(decodeSvg(waiting), expected);
  }
});
