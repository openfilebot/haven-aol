/**
 * True-streaming playback of Haven sealed objects in web clients.
 *
 * This is the one shared MediaSource (MSE) player every web client uses
 * (haven-dapp, the OpenMausBot player card, and future web clients). It
 * sits on top of `haven-aol/stream`: FilBeam/PDP serve only sealed bytes
 * by HTTP Range, `openSealed(...).readRange` decrypts them in this page,
 * and the decrypted bytes are fed progressively into a SourceBuffer.
 * No server ever sees plaintext, and no plaintext endpoint exists.
 *
 * Playback model:
 *
 * - The pump appends plaintext in FEE-chunk order starting at byte 0,
 *   so the first frame appears after roughly one chunk, not one file.
 * - Seeking inside an already-buffered range is native to MSE.
 * - Seeking to an unbuffered time aborts the pump and restarts it at
 *   the chunk-aligned byte offset estimated from the media duration,
 *   re-appending the init segment first (an MSE SourceBuffer requires
 *   an init segment before media data). This is exact for fragmented
 *   MP4 (each moof carries its own decode timestamp, and the parser
 *   resynchronises at the next moof); sealing should prefer fragmented
 *   MP4 for video. A plain MP4 still plays start-to-finish and seeks
 *   within whatever has buffered, but an unbuffered seek is only as
 *   good as the byte-rate estimate, because a plain MP4 has no index
 *   to map time to bytes exactly.
 * - Where MSE is unavailable, the same handle collects the plaintext
 *   and hands back a whole-file Blob URL. That is a presentation
 *   fallback for old browsers only — the sealed format, the key path,
 *   and the decryption code are identical on both paths.
 *
 * Key custody is unchanged: this module receives an already-open
 * `SealedObject` and never sees, stores, or logs a key.
 */

import { sealedSize, type SealedObject } from "./stream.js";

// ── Minimal structural DOM types ────────────────────────────────────
// Defined locally so this module compiles without a DOM lib (the
// haven-aol package builds for Node and browsers alike). Real
// HTMLVideoElement / SourceBuffer values satisfy these shapes.

export interface TimeRangesLike {
  readonly length: number;
  start(index: number): number;
  end(index: number): number;
}

export interface MediaElementLike {
  currentTime: number;
  readonly duration: number;
  readonly paused: boolean;
  readonly buffered: TimeRangesLike;
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
  play(): unknown;
}

interface SourceBufferLike {
  readonly updating: boolean;
  mode: string;
  buffered: TimeRangesLike;
  appendBuffer(data: Uint8Array): void;
  remove(start: number, end: number): void;
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

interface MediaSourceLike {
  readonly readyState: string;
  duration: number;
  addSourceBuffer(mimeType: string): SourceBufferLike;
  endOfStream(): void;
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

export interface MediaSourceFactory {
  create(): MediaSourceLike;
  isTypeSupported(mimeType: string): boolean;
  createObjectURL(source: MediaSourceLike): string;
  revokeObjectURL(url: string): void;
}

function defaultFactory(): MediaSourceFactory | null {
  const g = globalThis as unknown as Record<string, unknown>;
  const ctor = (g["ManagedMediaSource"] ?? g["MediaSource"]) as
    | (new () => MediaSourceLike)
    | undefined;
  if (!ctor) return null;
  const urlApi = g["URL"] as typeof URL | undefined;
  if (!urlApi?.createObjectURL) return null;
  return {
    create: () => new ctor(),
    isTypeSupported: (mime) =>
      (ctor as unknown as { isTypeSupported(t: string): boolean }).isTypeSupported(mime),
    createObjectURL: (source) =>
      urlApi.createObjectURL(source as unknown as Blob),
    revokeObjectURL: (url) => urlApi.revokeObjectURL(url),
  };
}

// ── Pure helpers (unit-tested without a DOM) ────────────────────────

export interface BufferedRange {
  readonly start: number;
  readonly end: number;
}

/** Snapshot a TimeRanges-shaped value into plain ranges. */
export function rangesOf(ranges: TimeRangesLike): BufferedRange[] {
  const out: BufferedRange[] = [];
  for (let i = 0; i < ranges.length; i++) out.push({ start: ranges.start(i), end: ranges.end(i) });
  return out;
}

/** True when `time` sits inside a buffered range (within tolerance). */
export function isBufferedAt(
  ranges: readonly BufferedRange[],
  time: number,
  toleranceSeconds = 0,
): boolean {
  return ranges.some((r) => time >= r.start - toleranceSeconds && time <= r.end + toleranceSeconds);
}

/**
 * The FEE-chunk-aligned plaintext byte offset to resume decryption
 * from for a seek to `timeSeconds`, estimated from the media duration.
 * Returns 0 when the duration or size is unknown (caller then keeps
 * the sequential pump, which reaches the seek point on its own).
 */
export function byteOffsetForTime(
  timeSeconds: number,
  durationSeconds: number,
  plaintextSize: number,
  chunkSize: number,
): number {
  if (!Number.isFinite(durationSeconds) || durationSeconds <= 0) return 0;
  if (!Number.isFinite(plaintextSize) || plaintextSize <= 0) return 0;
  if (timeSeconds <= 0) return 0;
  const ratio = Math.min(1, timeSeconds / durationSeconds);
  const raw = Math.floor(ratio * plaintextSize);
  const align = chunkSize > 0 ? chunkSize : 1;
  return Math.min(plaintextSize, Math.floor(raw / align) * align);
}

/** Whether this browser can MSE-play the given MIME type. */
export function supportsStreamingPlayback(mimeType: string, factory?: MediaSourceFactory | null): boolean {
  const f = factory ?? defaultFactory();
  if (!f) return false;
  try {
    return f.isTypeSupported(mimeType);
  } catch {
    return false;
  }
}

// ── The player ──────────────────────────────────────────────────────

export interface StreamingPlaybackOptions {
  /** Full MIME type (codecs included when known), e.g. `video/mp4`. */
  mimeType: string;
  /** Cancels decryption fetches and the pump. */
  signal?: AbortSignal;
  /** Injectable for tests; defaults to MediaSource/ManagedMediaSource. */
  factory?: MediaSourceFactory | null;
  /** Progress: (plaintextBytesAppended, plaintextSize). */
  onProgress?: (bytesAppended: number, plaintextSize: number) => void;
  /**
   * Every decrypted chunk with its plaintext offset. A seek restart
   * re-delivers chunks, so a sequential consumer (e.g. a background
   * cache write) should only accept chunks at its expected offset.
   */
  onChunk?: (chunk: Uint8Array, plaintextOffset: number) => void;
  /** Called once the playable URL exists (immediately for MSE). */
  onUrl?: (url: string) => void;
  onError?: (error: Error) => void;
}

export interface StreamingPlayback {
  /**
   * The URL to assign to the media element's `src`. Set synchronously
   * on the MSE path; null until `done` resolves on the Blob path,
   * where `onUrl` delivers it instead.
   */
  readonly url: string | null;
  /** True on the MSE path, false on the whole-file Blob path. */
  readonly streaming: boolean;
  /** Resolves when the whole plaintext has been appended (or blobbed). */
  readonly done: Promise<void>;
  /**
   * Bind the media element. Required for unbuffered-seek restarts;
   * buffered seeking works without it. Binding twice rebinds.
   */
  bindMedia(media: MediaElementLike): void;
  /** Revoke the URL, stop the pump, and detach listeners. */
  stop(): void;
}

const SEEK_TOLERANCE_SECONDS = 1.5;

export function createStreamingPlayback(
  sealed: SealedObject,
  options: StreamingPlaybackOptions,
): StreamingPlayback {
  const factory = options.factory ?? defaultFactory();
  const abort = new AbortController();
  const linkAbort = () => abort.abort();
  if (options.signal) {
    if (options.signal.aborted) abort.abort();
    else options.signal.addEventListener("abort", linkAbort, { once: true });
  }

  let media: MediaElementLike | null = null;
  let onSeeking: (() => void) | null = null;
  let stopped = false;

  const detachMedia = () => {
    if (media && onSeeking) media.removeEventListener("seeking", onSeeking);
    onSeeking = null;
  };

  // ── Whole-file Blob path (no MSE) ──────────────────────────────
  if (!factory || !supportsStreamingPlayback(options.mimeType, factory)) {
    let blobUrl: string | null = null;
    const done = (async () => {
      const parts: Uint8Array[] = [];
      let blobOffset = 0;
      for await (const chunk of sealed.chunks({ signal: abort.signal })) {
        parts.push(chunk);
        options.onChunk?.(chunk, blobOffset);
        blobOffset += chunk.byteLength;
      }
      if (stopped) return;
      const blob = new Blob(parts as BlobPart[], { type: options.mimeType.split(";")[0].trim() });
      blobUrl = URL.createObjectURL(blob);
      options.onUrl?.(blobUrl);
    })().catch((err: unknown) => {
      if (stopped || abort.signal.aborted) return;
      const error = err instanceof Error ? err : new Error(String(err));
      options.onError?.(error);
      throw error;
    });
    return {
      url: null,
      streaming: false,
      done,
      bindMedia(el) {
        media = el;
      },
      stop() {
        stopped = true;
        abort.abort();
        detachMedia();
        if (blobUrl) URL.revokeObjectURL(blobUrl);
        blobUrl = null;
      },
    };
  }

  // ── MSE path ───────────────────────────────────────────────────
  const mediaSource = factory.create();
  const objectUrl = factory.createObjectURL(mediaSource);
  options.onUrl?.(objectUrl);

  let sourceBuffer: SourceBufferLike | null = null;
  let bytesAppended = 0;
  let generation = 0;

  const waitUpdateEnd = (sb: SourceBufferLike): Promise<void> =>
    new Promise((resolve, reject) => {
      if (!sb.updating) return resolve();
      const doneOk = () => {
        sb.removeEventListener("updateend", doneOk);
        sb.removeEventListener("error", doneErr);
        resolve();
      };
      const doneErr = () => {
        sb.removeEventListener("updateend", doneOk);
        sb.removeEventListener("error", doneErr);
        reject(new Error("haven-aol/stream-player: SourceBuffer error"));
      };
      sb.addEventListener("updateend", doneOk);
      sb.addEventListener("error", doneErr);
    });

  async function append(sb: SourceBufferLike, bytes: Uint8Array): Promise<void> {
    if (bytes.byteLength === 0) return;
    await waitUpdateEnd(sb);
    try {
      sb.appendBuffer(bytes);
    } catch (err) {
      // Quota: drop already-played media behind the playhead, retry once.
      if ((err as { name?: string })?.name !== "QuotaExceededError" || !media) throw err;
      const behind = Math.max(0, media.currentTime - 30);
      if (behind <= 0) throw err;
      await waitUpdateEnd(sb);
      sb.remove(0, behind);
      await waitUpdateEnd(sb);
      sb.appendBuffer(bytes);
    }
    await waitUpdateEnd(sb);
    bytesAppended += bytes.byteLength;
  }

  async function pump(gen: number, fromOffset: number, size: number): Promise<void> {
    const sb = sourceBuffer;
    if (!sb) return;
    if (fromOffset > 0) {
      // A SourceBuffer needs an init segment before media data at a
      // new position: re-append the first FEE chunk (ftyp/moov).
      const initLength = Math.min(sealed.chunkSize, size);
      await append(sb, await sealed.readRange(0, initLength, abort.signal));
    }
    let offset = fromOffset;
    while (offset < size) {
      if (gen !== generation || stopped || abort.signal.aborted) return;
      const length = Math.min(sealed.chunkSize, size - offset);
      const chunk = await sealed.readRange(offset, length, abort.signal);
      if (gen !== generation || stopped || abort.signal.aborted) return;
      await append(sb, chunk);
      options.onChunk?.(chunk, offset);
      options.onProgress?.(bytesAppended, size);
      offset += length;
    }
    if (gen === generation && !stopped && mediaSource.readyState === "open") {
      try {
        mediaSource.endOfStream();
      } catch {
        // Already ended by a newer generation; non-fatal.
      }
      resolveDone();
    }
  }

  let resolveDone!: () => void;
  let rejectDone!: (err: Error) => void;
  const done = new Promise<void>((resolve, reject) => {
    resolveDone = resolve;
    rejectDone = reject;
  });

  const onSourceOpen = () => {
    void (async () => {
      try {
        sourceBuffer = mediaSource.addSourceBuffer(options.mimeType);
        try {
          sourceBuffer.mode = "segments";
        } catch {
          // Some browsers fix the mode; segments is the default anyway.
        }
        const size = await sealedSize(sealed);
        await pump(generation, 0, size);
      } catch (err) {
        if (stopped || abort.signal.aborted) return resolveDone();
        const error = err instanceof Error ? err : new Error(String(err));
        options.onError?.(error);
        rejectDone(error);
      }
    })();
  };
  mediaSource.addEventListener("sourceopen", onSourceOpen);

  return {
    url: objectUrl,
    streaming: true,
    done,
    bindMedia(el) {
      detachMedia();
      media = el;
      onSeeking = () => {
        const sb = sourceBuffer;
        if (!sb || !media || stopped) return;
        const target = media.currentTime;
        if (isBufferedAt(rangesOf(sb.buffered), target, SEEK_TOLERANCE_SECONDS)) return;
        const size = sealed.size;
        const offset = byteOffsetForTime(target, media.duration, size, sealed.chunkSize);
        if (offset <= 0) return; // No duration yet: the running pump will get there.
        generation++;
        void (async () => {
          try {
            const total = await sealedSize(sealed);
            await pump(generation, offset, total);
          } catch (err) {
            if (stopped || abort.signal.aborted) return;
            options.onError?.(err instanceof Error ? err : new Error(String(err)));
          }
        })();
      };
      media.addEventListener("seeking", onSeeking);
    },
    stop() {
      stopped = true;
      generation++;
      abort.abort();
      detachMedia();
      mediaSource.removeEventListener("sourceopen", onSourceOpen);
      if (mediaSource.readyState === "open") {
        try {
          mediaSource.endOfStream();
        } catch {
          // Closing anyway.
        }
      }
      factory.revokeObjectURL(objectUrl);
    },
  };
}
