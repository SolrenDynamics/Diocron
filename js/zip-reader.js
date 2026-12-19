/**
 * Diocron Offline ZIP Reader & Encoding Decoder
 * Zero external dependencies — works completely air-gapped in modern browsers and Node.js.
 * Supports ZIP Store (method 0) and Deflate (method 8 via Web DecompressionStream).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.DiocronZip = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /**
   * Auto-detects UTF-16 LE/BE BOM (common in Windows Task Scheduler XML exports)
   * or UTF-8 BOM and decodes an ArrayBuffer / Uint8Array to string.
   */
  function decodeTextBuffer(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      return new TextDecoder('utf-16le').decode(bytes.subarray(2));
    }
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      return new TextDecoder('utf-16be').decode(bytes.subarray(2));
    }
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      return new TextDecoder('utf-8').decode(bytes.subarray(3));
    }
    // Heuristic for BOM-less UTF-16 LE XML ("<\0?\0x\0m\0l\0")
    if (bytes.length >= 4 && bytes[0] === 0x3c && bytes[1] === 0x00 && bytes[3] === 0x00) {
      return new TextDecoder('utf-16le').decode(bytes);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  async function inflateRaw(compressedBytes) {
    if (typeof DecompressionStream !== 'undefined') {
      const ds = new DecompressionStream('deflate-raw');
      const writer = ds.writable.getWriter();
      writer.write(compressedBytes);
      writer.close();
      const chunks = [];
      const reader = ds.readable.getReader();
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.length;
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        out.set(c, offset);
        offset += c.length;
      }
      return out;
    }
    // Node.js fallback for offline unit testing
    if (typeof require === 'function') {
      const zlib = require('zlib');
      return new Uint8Array(zlib.inflateRawSync(Buffer.from(compressedBytes)));
    }
    throw new Error('Browser does not support DecompressionStream("deflate-raw"). Unzip the archive locally and drop jobs.xml directly.');
  }

  function findEndOfCentralDirectory(bytes) {
    // EOCD signature: 0x06054b50 (PK\x05\x06)
    const minOffset = Math.max(0, bytes.length - 65557);
    for (let i = bytes.length - 22; i >= minOffset; i--) {
      if (
        bytes[i] === 0x50 &&
        bytes[i + 1] === 0x4b &&
        bytes[i + 2] === 0x05 &&
        bytes[i + 3] === 0x06
      ) {
        return i;
      }
    }
    return -1;
  }

  /**
   * Extracts entries from a standard ZIP ArrayBuffer.
   * Returns Array<{ name: string, bytes: Uint8Array, text: () => string, encrypted: boolean }>
   */
  async function extractZip(arrayBuffer) {
    const bytes = arrayBuffer instanceof Uint8Array ? arrayBuffer : new Uint8Array(arrayBuffer);
    if (bytes.length < 22 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) {
      throw new Error('Not a valid ZIP archive.');
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const eocdOffset = findEndOfCentralDirectory(bytes);
    if (eocdOffset === -1) {
      throw new Error('ZIP End-of-Central-Directory record not found (archive may be truncated).');
    }

    const totalEntries = view.getUint16(eocdOffset + 10, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);

    const files = [];
    let ptr = cdOffset;
    let encryptedCount = 0;

    for (let idx = 0; idx < totalEntries; idx++) {
      if (ptr + 46 > bytes.length) break;
      const sig = view.getUint32(ptr, true);
      if (sig !== 0x02014b50) break;

      const flags = view.getUint16(ptr + 8, true);
      const method = view.getUint16(ptr + 10, true);
      const compSize = view.getUint32(ptr + 20, true);
      const nameLen = view.getUint16(ptr + 28, true);
      const extraLen = view.getUint16(ptr + 30, true);
      const commentLen = view.getUint16(ptr + 32, true);
      const localHeaderOffset = view.getUint32(ptr + 42, true);

      const nameBytes = bytes.subarray(ptr + 46, ptr + 46 + nameLen);
      const name = new TextDecoder('utf-8').decode(nameBytes);
      ptr += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith('/')) continue; // skip directories

      const isEncrypted = (flags & 0x01) !== 0;
      if (isEncrypted) {
        encryptedCount++;
        files.push({ name, bytes: new Uint8Array(0), encrypted: true, text: () => '' });
        continue;
      }

      // Read local file header to find exact data offset
      if (localHeaderOffset + 30 > bytes.length) continue;
      const localSig = view.getUint32(localHeaderOffset, true);
      if (localSig !== 0x04034b50) continue;

      const localNameLen = view.getUint16(localHeaderOffset + 26, true);
      const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      const compressed = bytes.subarray(dataStart, dataStart + compSize);

      let outBytes;
      if (method === 0) {
        outBytes = compressed;
      } else if (method === 8) {
        outBytes = await inflateRaw(compressed);
      } else {
        throw new Error(
          `ZIP entry "${name}" uses unsupported compression method (${method}). Please unzip locally and drop the XML files directly.`
        );
      }

      files.push({
        name,
        bytes: outBytes,
        encrypted: false,
        text: () => decodeTextBuffer(outBytes),
      });
    }

    if (encryptedCount > 0 && encryptedCount === files.length) {
      throw new Error(
        'This ZIP archive is password-encrypted. In VisualCron, re-export via File → Import/Export → Export settings, select Jobs only (leave Credentials unchecked), and leave Password blank.'
      );
    }

    return files;
  }

  return {
    decodeTextBuffer,
    extractZip,
  };
});
