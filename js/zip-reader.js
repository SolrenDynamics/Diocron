/**
 * Diocron Offline ZIP Reader & Encoding Decoder
 * Zero external dependencies — works completely air-gapped in modern browsers and Node.js.
 * Supports:
 *  - ZIP Store (method 0) and Deflate (method 8 via Web DecompressionStream)
 *  - Data-descriptor ZIPs (reads authoritative sizes from Central Directory)
 *  - Encrypted ZIP detection with actionable VisualCron guidance
 *  - ZIP64 guard with clear error messaging
 *  - UTF-16 LE/BE BOM, BOM-less UTF-16 LE XML, UTF-8 BOM, and Windows-1252 fallback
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
   * Auto-detects UTF-16 LE/BE BOM (common in Windows Task Scheduler XML exports),
   * BOM-less UTF-16 LE, UTF-8 BOM, valid UTF-8, and falls back to Windows-1252
   * for legacy ANSI RoboTask .tsk files.
   */
  function decodeTextBuffer(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    if (bytes.length === 0) return '';

    if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
      return new TextDecoder('utf-16le').decode(bytes.subarray(2));
    }
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      return new TextDecoder('utf-16be').decode(bytes.subarray(2));
    }
    if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
      return new TextDecoder('utf-8').decode(bytes.subarray(3));
    }
    // Heuristic for BOM-less UTF-16 LE text/XML (high ratio of NULs in odd indices)
    if (bytes.length >= 8) {
      let oddNulls = 0;
      const sampleLen = Math.min(64, bytes.length - (bytes.length % 2));
      for (let i = 1; i < sampleLen; i += 2) {
        if (bytes[i] === 0x00) oddNulls++;
      }
      if (oddNulls / (sampleLen / 2) > 0.75) {
        return new TextDecoder('utf-16le').decode(bytes);
      }
    }

    // Strict UTF-8 first; if invalid bytes exist (e.g. legacy ANSI RoboTask .tsk), decode Windows-1252
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (_) {
      try {
        return new TextDecoder('windows-1252').decode(bytes);
      } catch (__) {
        return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      }
    }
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
    throw new Error('Browser does not support DecompressionStream("deflate-raw"). Unzip the archive locally and drop the XML/.tsk files directly.');
  }

  function findEndOfCentralDirectory(bytes) {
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
      throw new Error('ZIP End-of-Central-Directory record not found (archive may be truncated or corrupted).');
    }

    const totalEntries = view.getUint16(eocdOffset + 10, true);
    const cdOffset = view.getUint32(eocdOffset + 16, true);
    if (totalEntries === 0xffff || cdOffset === 0xffffffff) {
      throw new Error('This archive uses ZIP64 (>4 GB or >65,535 entries). Please unzip locally and drop jobs.xml directly.');
    }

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

      if (compSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
        throw new Error('Archive entry uses ZIP64 offsets. Please unzip locally and drop the XML files directly.');
      }

      const nameBytes = bytes.subarray(ptr + 46, ptr + 46 + nameLen);
      const name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes).replace(/\\/g, '/');
      ptr += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith('/')) continue; // skip directories

      const isEncrypted = (flags & 0x01) !== 0;
      if (isEncrypted) {
        encryptedCount++;
        files.push({ name, bytes: new Uint8Array(0), encrypted: true, text: () => '' });
        continue;
      }

      if (localHeaderOffset + 30 > bytes.length) continue;
      const localSig = view.getUint32(localHeaderOffset, true);
      if (localSig !== 0x04034b50) continue;

      const localNameLen = view.getUint16(localHeaderOffset + 26, true);
      const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      if (dataStart + compSize > bytes.length) {
        throw new Error(`ZIP entry "${name}" extends beyond archive size (file may be truncated).`);
      }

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
