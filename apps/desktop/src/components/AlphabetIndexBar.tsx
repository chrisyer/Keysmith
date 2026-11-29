import { useRef, useState } from 'react';
import type { AlphabetLetter } from '../utils/alphabetIndex';

interface AlphabetIndexBarProps {
  letters: AlphabetLetter[];
  activeLetter: AlphabetLetter | null;
  onSelectLetter: (letter: AlphabetLetter) => void;
}

export function AlphabetIndexBar({
  letters,
  activeLetter,
  onSelectLetter,
}: AlphabetIndexBarProps) {
  const trackRef = useRef<HTMLDivElement>(null);
  const lastSelectedRef = useRef<AlphabetLetter | null>(null);
  const [draggingLetter, setDraggingLetter] = useState<AlphabetLetter | null>(null);
  const [bubbleOffsetY, setBubbleOffsetY] = useState<number>(0);

  if (letters.length <= 1) {
    return null;
  }

  const pickLetterAtY = (clientY: number): { letter: AlphabetLetter; offsetY: number } | null => {
    const track = trackRef.current;
    if (!track || letters.length === 0) return null;
    const rect = track.getBoundingClientRect();
    if (rect.height <= 0) return null;

    const clampedY = Math.max(rect.top, Math.min(rect.bottom - 0.01, clientY));
    const ratio = (clampedY - rect.top) / rect.height;
    const index = Math.max(0, Math.min(letters.length - 1, Math.floor(ratio * letters.length)));
    const letter = letters[index];
    const letterCenterY = ((index + 0.5) / letters.length) * rect.height;
    return { letter, offsetY: letterCenterY };
  };

  const triggerSelection = (clientY: number) => {
    const picked = pickLetterAtY(clientY);
    if (!picked) return;
    setDraggingLetter(picked.letter);
    setBubbleOffsetY(picked.offsetY);
    if (lastSelectedRef.current !== picked.letter) {
      lastSelectedRef.current = picked.letter;
      onSelectLetter(picked.letter);
    }
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    e.currentTarget.setPointerCapture(e.pointerId);
    lastSelectedRef.current = null;
    triggerSelection(e.clientY);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
    e.preventDefault();
    triggerSelection(e.clientY);
  };

  const endDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    lastSelectedRef.current = null;
    setDraggingLetter(null);
  };

  const highlightedLetter = draggingLetter ?? activeLetter;

  return (
    <div
      className="pointer-events-auto absolute right-1.5 top-1/2 -translate-y-1/2 z-20 max-h-[calc(100%-12px)] flex items-center"
      aria-label="A-Z index"
      role="navigation"
    >
      {draggingLetter && (
        <div
          aria-hidden="true"
          style={{ top: `${bubbleOffsetY}px` }}
          className="pointer-events-none absolute right-7 -translate-y-1/2 w-9 h-9 rounded-full bg-[var(--accent-primary)] text-white shadow-lg flex items-center justify-center text-sm font-bold select-none"
        >
          {draggingLetter}
        </div>
      )}

      <div
        ref={trackRef}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        className="flex flex-col items-center justify-center rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/85 backdrop-blur-md shadow-sm py-1 px-0.5 select-none touch-none cursor-pointer max-h-full overflow-hidden"
      >
        {letters.map((letter) => {
          const isHighlighted = highlightedLetter === letter;
          return (
            <span
              key={letter}
              className={`w-[17px] h-[14px] flex items-center justify-center rounded-full text-[9.5px] leading-none font-semibold transition-colors ${
                isHighlighted
                  ? 'text-[var(--accent-primary)] bg-[var(--bg-selected)] font-bold'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              {letter}
            </span>
          );
        })}
      </div>
    </div>
  );
}
