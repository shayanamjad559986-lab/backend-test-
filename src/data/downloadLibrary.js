import fs from 'node:fs';
import path from 'node:path';
import { BACKEND_ROOT } from '../config/env.js';

// ============================================================================
// AUTHORIZED DOWNLOAD LIBRARY (single source of truth)
// - Files are resolved ONLY through this registry (never by user input path).
// - Filename + MIME type come from trusted metadata, never from the request.
// - Every path is verified to stay inside FILES_ROOT (no path traversal).
// ============================================================================

export const FILES_ROOT = path.resolve(BACKEND_ROOT, 'storage/files');

const LIBRARY = [
  {
    fileId: 'sample_pdf',
    fileName: 'UltraDownloader_Sample_Guide.pdf',
    mimeType: 'application/pdf',
    title: 'UltraDownloader Sample Guide (PDF)',
    requiresAuth: false,
  },
  {
    fileId: 'sample_zip',
    fileName: 'UltraDownloader_Sample_Pack.zip',
    mimeType: 'application/zip',
    title: 'UltraDownloader Sample Pack (ZIP)',
    requiresAuth: false,
  },
  {
    fileId: 'pro_pack_zip',
    fileName: 'UltraDownloader_Pro_Pack.zip',
    mimeType: 'application/zip',
    title: 'UltraDownloader Pro Pack (account required)',
    requiresAuth: true,
  },
];

// ============================================================================
// SELF-PROVISIONING SAMPLE FILES
// `storage/` is gitignored runtime state, so a fresh clone (or the delivered
// zip) has NO sample files and the public /files/library would be empty — a
// real "works on my machine" deployment bug. These are tiny, deterministic
// DETERMINISTIC fixtures generated on first boot, never downloaded content.
// ============================================================================
function buildSamplePdf(title) {
  const safeTitle = String(title).replace(/[()\\]/g, '');
  const stream = `BT /F1 12 Tf 40 780 Td (${safeTitle}) Tj ET`;
  // A real PDF must END with %%EOF, so any padding comment goes BEFORE the
  // trailer — appending text after %%EOF produces a file many readers reject.
  const padding = `% ${'UltraDownloader offline sample fixture. '.repeat(30)}\n`;
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ];
  let pdf = `%PDF-1.4\n${padding}`;
  const offsets = [];
  objects.forEach((body, i) => {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefStart = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;
  return Buffer.from(pdf, 'latin1');
}

function buildSampleZip(entryName, payload) {
  // Minimal, spec-correct single-entry ZIP (stored, no compression).
  const nameBuf = Buffer.from(entryName, 'utf8');
  const data = Buffer.from(payload, 'utf8');
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  let crc = 0xffffffff;
  for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  crc = (crc ^ 0xffffffff) >>> 0;

  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0, 6);
  local.writeUInt16LE(0, 8); // stored
  local.writeUInt16LE(0, 10);
  local.writeUInt16LE(0, 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(data.length, 18);
  local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  local.writeUInt16LE(0, 28);

  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE(20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(0, 8);
  central.writeUInt16LE(0, 10);
  central.writeUInt16LE(0, 12);
  central.writeUInt16LE(0, 14);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(data.length, 20);
  central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(nameBuf.length, 28);
  central.writeUInt16LE(0, 30);
  central.writeUInt16LE(0, 32);
  central.writeUInt16LE(0, 34);
  central.writeUInt16LE(0, 36);
  central.writeUInt32LE(0, 38);
  central.writeUInt32LE(0, 42);

  const centralStart = local.length + nameBuf.length + data.length;
  const centralSize = central.length + nameBuf.length;

  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(centralStart, 16);
  end.writeUInt16LE(0, 20);

  return Buffer.concat([local, nameBuf, data, central, nameBuf, end]);
}

/**
 * Create any missing sample file. Safe to call on every boot: an existing file
 * is never overwritten, and a write failure is reported to the caller instead
 * of crashing the process (the app must still boot in standby).
 */
export function provisionSampleLibraryFiles() {
  const created = [];
  const failed = [];
  try {
    fs.mkdirSync(FILES_ROOT, { recursive: true });
  } catch (err) {
    return { created, failed: [{ file: FILES_ROOT, error: err.message }] };
  }

  const builders = {
    sample_pdf: () => buildSamplePdf('UltraDownloader Sample Guide'),
    sample_zip: () =>
      buildSampleZip(
        'UltraDownloader_Sample_Pack/README.txt',
        'UltraDownloader V10.1 sample pack.\nThis file is a self-provisioned offline fixture.\n'
      ),
    pro_pack_zip: () =>
      buildSampleZip(
        'UltraDownloader_Pro_Pack/README.txt',
        'UltraDownloader Pro Pack (account required).\nSelf-provisioned offline fixture.\n'
      ),
  };

  for (const entry of LIBRARY) {
    const target = assertInsideRoot(path.resolve(FILES_ROOT, entry.fileName));
    try {
      if (fs.existsSync(target) && fs.statSync(target).size > 0) continue;
      fs.writeFileSync(target, builders[entry.fileId]());
      created.push(entry.fileName);
    } catch (err) {
      failed.push({ file: entry.fileName, error: err.message });
    }
  }
  return { created, failed };
}

function assertInsideRoot(absolutePath) {
  const normalizedRoot = FILES_ROOT.endsWith(path.sep) ? FILES_ROOT : `${FILES_ROOT}${path.sep}`;
  if (!absolutePath.startsWith(normalizedRoot)) {
    const err = new Error('Resolved file path escapes the download storage root.');
    err.code = 'PATH_TRAVERSAL_BLOCKED';
    throw err;
  }
  return absolutePath;
}

export function getLibraryEntry(fileId) {
  const cleanId = String(fileId || '').trim();
  const entry = LIBRARY.find((item) => item.fileId === cleanId);
  if (!entry) return null;

  // Build the absolute path from trusted metadata only.
  const absolutePath = assertInsideRoot(path.resolve(FILES_ROOT, entry.fileName));
  let exists = false;
  let sizeBytes = 0;
  try {
    const stat = fs.statSync(absolutePath);
    exists = stat.isFile();
    sizeBytes = exists ? stat.size : 0;
  } catch {
    exists = false;
  }

  return { ...entry, absolutePath, exists, sizeBytes };
}

export function listLibraryFiles({ includeProtected = false } = {}) {
  return LIBRARY.filter((item) => includeProtected || !item.requiresAuth).map((item) => {
    const resolved = getLibraryEntry(item.fileId);
    return {
      fileId: resolved.fileId,
      fileName: resolved.fileName,
      mimeType: resolved.mimeType,
      title: resolved.title,
      requiresAuth: resolved.requiresAuth,
      sizeBytes: resolved.sizeBytes,
      available: resolved.exists,
      downloadPath: `/api/v1/files/${resolved.fileId}/download`,
    };
  });
}

export const ALLOWED_DOWNLOAD_EXTENSIONS = Object.freeze([
  'pdf',
  'zip',
  'mp4',
  'mkv',
  'webm',
  'mp3',
  'm4a',
  'ts',
  'wav',
  'png',
  'jpg',
  'jpeg',
  'txt',
  'csv',
  'json',
]);

export const MIME_BY_EXTENSION = Object.freeze({
  pdf: 'application/pdf',
  zip: 'application/zip',
  mp4: 'video/mp4',
  mkv: 'video/x-matroska',
  webm: 'video/webm',
  mp3: 'audio/mpeg',
  m4a: 'audio/mp4',
  ts: 'video/mp2t',
  wav: 'audio/wav',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  txt: 'text/plain; charset=utf-8',
  csv: 'text/csv; charset=utf-8',
  json: 'application/json; charset=utf-8',
});

export function mimeFromExtension(ext) {
  return MIME_BY_EXTENSION[String(ext || '').toLowerCase()] || 'application/octet-stream';
}
