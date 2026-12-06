import { Download, FileText, FileUp, Image as ImageIcon, Paperclip, Trash2 } from 'lucide-react';
import type { ChangeEvent, RefObject } from 'react';
import { MarkdownPreview } from '../../components/MarkdownPreview';
import { useI18n } from '../../i18n';
import type { AttachmentDownloadResult, ItemAttachment } from '../../types/domain';
import { decodeBase64Utf8, isPreviewableAttachment } from './detailHelpers';

interface DetailAttachmentsSectionProps {
  attachments?: ItemAttachment[];
  localMode: boolean;
  uploadingAtt: boolean;
  previewAtt: AttachmentDownloadResult | null;
  setPreviewAtt: (att: AttachmentDownloadResult | null) => void;
  fileInputRef: RefObject<HTMLInputElement | null>;
  onUpload: (e: ChangeEvent<HTMLInputElement>) => Promise<void>;
  onDownload: (attachmentId: string, previewOnly?: boolean) => Promise<void>;
  onDelete: (attachmentId: string, fileName: string) => Promise<void>;
}

export function DetailAttachmentsSection({
  attachments = [],
  localMode,
  uploadingAtt,
  previewAtt,
  setPreviewAtt,
  fileInputRef,
  onUpload,
  onDownload,
  onDelete,
}: DetailAttachmentsSectionProps) {
  const { dict, fmt } = useI18n();
  const attCount = attachments.length;
  const isCompactEmpty = attCount === 0 && !previewAtt;

  return (
    <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
      <div
        className={`px-4 py-2.5 flex items-center justify-between gap-2 ${
          isCompactEmpty ? '' : 'border-b border-[var(--border-subtle)]'
        }`}
      >
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
          <Paperclip size={13} />
          {fmt(dict.detail.attachments, { count: attCount })}
        </span>
        <div>
          <input
            ref={fileInputRef}
            type="file"
            className="hidden"
            onChange={(e) => void onUpload(e)}
          />
          <button
            type="button"
            disabled={uploadingAtt}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer"
          >
            <FileUp size={12} />
            {uploadingAtt ? dict.detail.uploadingAttachment : dict.detail.uploadAttachment}
          </button>
        </div>
      </div>

      {attCount > 0 && (
        <div className="divide-y divide-[var(--border-subtle)]">
          {attachments.map((att) => {
            const isImage = /\.(png|jpe?g|webp|gif|svg)$/i.test(att.fileName);
            const canPreview = isPreviewableAttachment(att.fileName);
            return (
              <div
                key={att.id}
                className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-medium text-[var(--text-primary)] truncate">{att.fileName}</div>
                  <div className="text-[10.5px] text-[var(--text-secondary)]">
                    {att.sizeName} ·{' '}
                    {localMode
                      ? dict.localVault.attachmentLocalStatus
                      : att.hasLocalData
                        ? dict.detail.attachmentCachedLocal
                        : dict.detail.attachmentCloudOnly}
                  </div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  {canPreview && (
                    <button
                      type="button"
                      onClick={() => void onDownload(att.id, true)}
                      aria-label={fmt(dict.detail.previewAttachmentAria, { name: att.fileName })}
                      className="p-1.5 rounded-md hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--accent-primary)] cursor-pointer"
                    >
                      {isImage ? <ImageIcon size={13} /> : <FileText size={13} />}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void onDownload(att.id, false)}
                    aria-label={fmt(dict.detail.downloadAttachmentAria, { name: att.fileName })}
                    className="p-1.5 rounded-md hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--accent-primary)] cursor-pointer"
                  >
                    <Download size={13} />
                  </button>
                  <button
                    type="button"
                    onClick={() => void onDelete(att.id, att.fileName)}
                    aria-label={fmt(dict.detail.deleteAttachmentAria, { name: att.fileName })}
                    className="p-1.5 rounded-md hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {previewAtt && (() => {
        const lowerName = previewAtt.fileName.toLowerCase();
        const isImg =
          previewAtt.mimeType.startsWith('image/') || /\.(png|jpe?g|webp|gif|svg)$/i.test(lowerName);
        const isPdf = previewAtt.mimeType === 'application/pdf' || lowerName.endsWith('.pdf');
        const isMarkdown = /\.(md|markdown)$/i.test(lowerName);
        const decodedText = !isImg && !isPdf ? decodeBase64Utf8(previewAtt.dataBase64) : '';
        let formattedText = decodedText;
        if (lowerName.endsWith('.json') && decodedText) {
          try {
            formattedText = JSON.stringify(JSON.parse(decodedText), null, 2);
          } catch {
            formattedText = decodedText;
          }
        }
        return (
          <div className="p-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)] flex flex-col gap-2">
            <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <span>{fmt(dict.detail.imagePreviewTitle, { name: previewAtt.fileName })}</span>
              <button
                type="button"
                onClick={() => setPreviewAtt(null)}
                className="text-[var(--accent-primary)] hover:underline cursor-pointer"
              >
                {dict.detail.collapsePreviewBtn}
              </button>
            </div>
            {isImg ? (
              <img
                src={`data:${previewAtt.mimeType || 'image/png'};base64,${previewAtt.dataBase64}`}
                alt={previewAtt.fileName}
                className="max-h-60 object-contain rounded-lg border border-[var(--border-subtle)] bg-black/10"
              />
            ) : isPdf ? (
              <iframe
                src={`data:application/pdf;base64,${previewAtt.dataBase64}`}
                title={previewAtt.fileName}
                className="w-full h-72 rounded-lg border border-[var(--border-subtle)] bg-white"
              />
            ) : isMarkdown ? (
              <div className="p-3 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] max-h-72 overflow-y-auto">
                <MarkdownPreview content={decodedText} />
              </div>
            ) : (
              <pre className="max-h-64 overflow-auto p-3 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] font-mono-tabular text-xs text-[var(--text-primary)] whitespace-pre-wrap break-words">
                {formattedText}
              </pre>
            )}
          </div>
        );
      })()}
    </div>
  );
}
