export function isPreviewableAttachment(fileName: string): boolean {
  return /\.(png|jpe?g|webp|gif|svg|pdf|md|markdown|json|txt|csv|pem|pub|log|ya?ml|toml)$/i.test(
    fileName,
  );
}

export function decodeBase64Utf8(b64: string): string {
  try {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return '';
  }
}
