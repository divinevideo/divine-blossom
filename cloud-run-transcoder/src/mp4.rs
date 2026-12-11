// ABOUTME: Minimal ISO-BMFF `moov` reader plus in-place duration and sound-edit patches
// ABOUTME: Used to keep the transcoded MP4 derivatives loopable without a seam

//! What this exists for
//!
//! A looping player restarts at `mvhd.duration`. ffmpeg writes that field as
//! the longest track's presentation end, and the muxed audio track can outlive
//! the picture by a frame or two — so the movie keeps running
//! after the last video sample and the player holds the final frame across the
//! gap. Clamping the movie header to the video track's presentation end costs
//! no samples and removes the stall (issue #235).
//!
//! The sound track can also open with encoder priming that the source never
//! signalled, which plays as silence at every seam. [`skip_audio_priming`]
//! signals it after the fact with the sound track's edit list (issue #430).
//! Sound remuxed from a `.ts` lost the edit that signalled its priming and
//! end padding, and [`skip_audio_priming_and_padding`] writes it back.
//!
//! Everything here walks box headers only, so it never touches sample data and
//! runs in microseconds regardless of file size.

use anyhow::{anyhow, ensure, Result};

/// Header layout per ISO/IEC 14496-12: a 32-bit size, then a 4-byte type.
const BOX_HEADER_LEN: usize = 8;
/// `size == 1` means the real size follows the type as a 64-bit value.
const LARGE_SIZE_LEN: usize = 8;
/// Cap the walk so a malformed file cannot spin us through millions of boxes.
const MAX_BOXES_SCANNED: usize = 4096;
/// `AudioObjectType` 2 in an AudioSpecificConfig: AAC Low Complexity.
const AUDIO_OBJECT_TYPE_AAC_LC: u8 = 2;
/// Maximum audio-only tail that may be treated as muxing overhang.
const MAX_VIDEO_OVERHANG_MILLIS: u64 = 250;

/// The parts of a `moov` that decide how a clip loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovieFacts {
    /// `mvhd.timescale` — the unit of every duration in this struct except
    /// the media ones, which we do not read.
    pub timescale: u32,
    /// `mvhd.duration`, the point a looping player restarts at.
    pub duration: u64,
    /// The longest video track's `tkhd.duration`, i.e. the end of the
    /// picture's presentation. `None` when the file carries no video track.
    pub video_duration: Option<u64>,
    /// Whether the file carries a sound track at all.
    pub has_audio_track: bool,
    /// The sound track's AudioSpecificConfig, as stored in `esds`. `None` when
    /// there is no audio track, or when its decoder config is missing.
    pub audio_specific_config: Option<Vec<u8>>,
}

impl MovieFacts {
    /// How far `mvhd.duration` runs past the last video sample, in the movie
    /// timescale. Zero when the movie ends with the picture, or when there is
    /// no video track to compare against.
    pub fn video_overhang(&self) -> u64 {
        match self.video_duration {
            Some(video) => self.duration.saturating_sub(video),
            None => 0,
        }
    }

    /// The value `mvhd.duration` should carry so the movie ends with the
    /// picture, or `None` when there is nothing to correct.
    pub fn clamped_movie_duration(&self) -> Option<u64> {
        let video = self.video_duration?;
        // A zero-length video track means ffmpeg could not measure the
        // picture — a `.ts` whose video stream carried no decodable frames,
        // say. Clamping to that would declare a zero-length movie, which is
        // far worse than the stall this exists to remove.
        if video == 0 || self.duration <= video || self.timescale == 0 {
            return None;
        }
        // A small tail is muxing granularity; a long one is source content.
        // Never shorten an intentional audio tail just to make the picture loop.
        is_muxing_overhang(self.duration - video, self.timescale).then_some(video)
    }

    /// Whether the sound track carries a usable AAC-LC decoder config.
    ///
    /// A file with no audio at all counts as fine — there is nothing to be
    /// wrong. A sound track whose `esds` lost its DecoderSpecificInfo does
    /// not: no player can initialise a decoder from it.
    pub fn has_usable_audio_config(&self) -> bool {
        if !self.has_audio_track {
            return true;
        }
        match &self.audio_specific_config {
            Some(asc) => asc.len() >= 2 && (asc[0] >> 3) == AUDIO_OBJECT_TYPE_AAC_LC,
            None => false,
        }
    }
}

/// Whether a tail of `overhang` past the picture, in `timescale`, is short
/// enough to be muxing overhang rather than sound the clip carries on purpose.
fn is_muxing_overhang(overhang: u64, timescale: u32) -> bool {
    u128::from(overhang) * 1000 <= u128::from(timescale) * u128::from(MAX_VIDEO_OVERHANG_MILLIS)
}

/// Read the movie header and track durations out of an ISO-BMFF file.
pub fn read_movie_facts(data: &[u8]) -> Result<MovieFacts> {
    let moov = find_box(data, 0, data.len(), b"moov")
        .ok_or_else(|| anyhow!("no moov box: not a readable MP4"))?;

    let mvhd = find_box(data, moov.start, moov.end, b"mvhd")
        .ok_or_else(|| anyhow!("moov has no mvhd box"))?;
    let (timescale, duration, _) = read_mvhd(data, &mvhd)?;

    let mut video_duration = None;
    let mut has_audio_track = false;
    let mut audio_specific_config = None;

    for trak in boxes_of_type(data, moov.start, moov.end, b"trak") {
        let Some(handler) = track_handler(data, &trak) else {
            continue;
        };
        match &handler {
            b"vide" => {
                let duration = track_duration(data, &trak)?;
                video_duration = Some(video_duration.map_or(duration, |v: u64| v.max(duration)));
            }
            b"soun" => {
                has_audio_track = true;
                if audio_specific_config.is_none() {
                    audio_specific_config = track_audio_specific_config(data, &trak);
                }
            }
            _ => {}
        }
    }

    Ok(MovieFacts {
        timescale,
        duration,
        video_duration,
        has_audio_track,
        audio_specific_config,
    })
}

/// Overwrite `mvhd.duration` in place and return the value it replaced.
///
/// The field keeps its declared width, so the file's length and every chunk
/// offset in it are untouched — a `+faststart` layout stays faststart.
pub fn write_movie_duration(data: &mut [u8], duration: u64) -> Result<u64> {
    let moov = find_box(data, 0, data.len(), b"moov")
        .ok_or_else(|| anyhow!("no moov box: not a readable MP4"))?;
    let mvhd = find_box(data, moov.start, moov.end, b"mvhd")
        .ok_or_else(|| anyhow!("moov has no mvhd box"))?;
    let (_, previous, offset) = read_mvhd(data, &mvhd)?;

    if version_of(data, &mvhd)? == 1 {
        data[offset..offset + 8].copy_from_slice(&duration.to_be_bytes());
    } else {
        let narrowed = u32::try_from(duration)
            .map_err(|_| anyhow!("duration {duration} does not fit a version 0 mvhd"))?;
        data[offset..offset + 4].copy_from_slice(&narrowed.to_be_bytes());
    }

    Ok(previous)
}

/// One entry of an `elst` edit list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edit {
    /// How long the edit plays, in the movie timescale.
    pub segment_duration: u64,
    /// Where in the track's media the edit starts, in the media timescale.
    /// [`EMPTY_EDIT`] marks an edit that presents nothing.
    pub media_time: i64,
    /// `media_rate_integer` and `media_rate_fraction` as one 16.16 value.
    pub media_rate: u32,
}

/// `elst.media_time` of an empty edit: time in which the track shows nothing.
pub const EMPTY_EDIT: i64 = -1;
/// An edit's media rate of 1.0, in 16.16 fixed point.
const NORMAL_MEDIA_RATE: u32 = 0x0001_0000;

/// Start the sound track `samples` into its media, so players skip those
/// samples the way they skip an ordinary AAC encoder's priming (issue #430).
///
/// An edit whose `media_time` points past the priming is how MP4 signals it:
/// ffmpeg writes exactly that for its own encoder's priming, and AVFoundation
/// and ffmpeg drop the samples it skips. The sound then starts at movie time
/// zero with the first sample after them.
///
/// The caller must have restarted both streams at their own first packet, so
/// the file has the shape ffmpeg writes for that: one sound track whose only
/// edit starts at media time 0, and no video track that opens with an empty
/// edit. Anything else is an error, and then nothing is written.
///
/// Only fixed-width fields change: the sound track's edit and `tkhd.duration`,
/// and `mvhd.duration`. The file length and every chunk offset stay put, so a
/// `+faststart` layout stays faststart.
pub fn skip_audio_priming(data: &mut [u8], samples: u64, sample_rate: u32) -> Result<()> {
    edit_sound_track(data, samples, sample_rate, SoundEnd::Media)
}

/// As [`skip_audio_priming`], and also end the sound with the picture when it
/// runs past it by no more than muxing overhang.
///
/// Behind the skipped priming, the media ends with the encoder's end padding:
/// the rest of its last frame, up to 23 ms at 44.1 kHz. An MP4 trims it with
/// the same edit, but a `.ts` cannot signal it, so the remux kept it as sound.
/// A player that plays files back to back then plays it between them, as
/// silence over the held last picture. Ending the sound with the picture, as
/// [`MovieFacts::clamped_movie_duration`] already ends the movie, removes it.
/// A longer tail is sound the source carries past its picture, and stays.
pub fn skip_audio_priming_and_padding(
    data: &mut [u8],
    samples: u64,
    sample_rate: u32,
) -> Result<()> {
    edit_sound_track(data, samples, sample_rate, SoundEnd::Picture)
}

/// Where the sound track's edit ends once it skips the priming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SoundEnd {
    /// With the rest of the media.
    Media,
    /// With the picture, when the media runs on past it by no more than
    /// muxing overhang.
    Picture,
}

fn edit_sound_track(data: &mut [u8], samples: u64, sample_rate: u32, end: SoundEnd) -> Result<()> {
    let moov = find_box(data, 0, data.len(), b"moov")
        .ok_or_else(|| anyhow!("no moov box: not a readable MP4"))?;
    let mvhd = find_box(data, moov.start, moov.end, b"mvhd")
        .ok_or_else(|| anyhow!("moov has no mvhd box"))?;
    let (movie_timescale, _, movie_duration_at) = read_mvhd(data, &mvhd)?;
    let movie_header_is_wide = version_of(data, &mvhd)? == 1;
    ensure!(movie_timescale > 0, "movie timescale is zero");

    let mut sound = None;
    let mut picture = None;
    let mut longest_other_track = 0u64;
    let traks: Vec<BoxSpan> = boxes_of_type(data, moov.start, moov.end, b"trak").collect();
    for trak in traks {
        let handler = track_handler(data, &trak);
        if handler == Some(*b"soun") {
            ensure!(sound.replace(trak).is_none(), "more than one sound track");
            continue;
        }
        let duration = track_duration(data, &trak)?;
        if handler == Some(*b"vide") {
            picture = Some(picture.map_or(duration, |longest: u64| longest.max(duration)));
            let opens_empty = track_edits(data, &trak)?
                .first()
                .is_some_and(|edit| edit.media_time == EMPTY_EDIT);
            // Skipping samples moves the sound earlier against a picture that
            // starts at zero. A picture that still starts late would add its
            // delay to that shift.
            ensure!(
                !opens_empty,
                "the video track still opens with an empty edit"
            );
        }
        longest_other_track = longest_other_track.max(duration);
    }
    let sound = sound.ok_or_else(|| anyhow!("no sound track"))?;
    let picture = picture.ok_or_else(|| anyhow!("no video track to start the sound with"))?;

    let (media_timescale, media_duration) = media_timescale_and_duration(data, &sound)?;
    ensure!(
        media_timescale == sample_rate,
        "sound media timescale {media_timescale} is not the sample rate {sample_rate}"
    );
    ensure!(
        samples > 0 && samples < media_duration,
        "cannot skip {samples} of {media_duration} samples"
    );

    let elst = edit_list(data, &sound).ok_or_else(|| anyhow!("sound track has no edit list"))?;
    let edits = read_edits(data, &elst)?;
    let [edit] = edits.as_slice() else {
        return Err(anyhow!(
            "sound track has {} edits, expected one",
            edits.len()
        ));
    };
    ensure!(
        edit.media_time == 0 && edit.media_rate == NORMAL_MEDIA_RATE,
        "sound track edit does not start at media time 0: {edit:?}"
    );

    // ffmpeg rounds the skipped part of a track that starts before zero up, in
    // the movie timescale. Doing the same writes what ffmpeg itself would.
    let skipped =
        (u128::from(samples) * u128::from(movie_timescale)).div_ceil(u128::from(media_timescale));
    let duration = u128::from(edit.segment_duration)
        .checked_sub(skipped)
        .filter(|duration| *duration > 0)
        .ok_or_else(|| anyhow!("skipping {samples} samples leaves no sound to play"))?;
    let duration = u64::try_from(duration)?;
    let duration = match end {
        SoundEnd::Picture
            if picture > 0
                && duration > picture
                && is_muxing_overhang(duration - picture, movie_timescale) =>
        {
            picture
        }
        _ => duration,
    };
    let movie_duration = longest_other_track.max(duration);

    // Encode every field before writing any, so a value that does not fit
    // its box version leaves the file untouched.
    let elst_is_wide = version_of(data, &elst)? == 1;
    let media_time = i64::try_from(samples)?;
    let mut entry = field_bytes(duration, elst_is_wide)?;
    if elst_is_wide {
        entry.extend_from_slice(&media_time.to_be_bytes());
    } else {
        let narrowed = i32::try_from(media_time)
            .map_err(|_| anyhow!("media time {media_time} does not fit a version 0 elst"))?;
        entry.extend_from_slice(&narrowed.to_be_bytes());
    }
    let (track_duration_at, track_header_is_wide) = track_duration_field(data, &sound)?;
    let track = field_bytes(duration, track_header_is_wide)?;
    let movie = field_bytes(movie_duration, movie_header_is_wide)?;

    // version(1) + flags(3) + entry_count(4), then the first entry.
    let entry_at = elst.start + 8;
    data[entry_at..entry_at + entry.len()].copy_from_slice(&entry);
    data[track_duration_at..track_duration_at + track.len()].copy_from_slice(&track);
    data[movie_duration_at..movie_duration_at + movie.len()].copy_from_slice(&movie);
    Ok(())
}

/// The edits of the first track with `handler`, for checking a finished file.
#[cfg(test)]
pub fn track_edits_of(data: &[u8], handler: &[u8; 4]) -> Result<Vec<Edit>> {
    let moov = find_box(data, 0, data.len(), b"moov")
        .ok_or_else(|| anyhow!("no moov box: not a readable MP4"))?;
    let trak = boxes_of_type(data, moov.start, moov.end, b"trak")
        .find(|trak| track_handler(data, trak).as_ref() == Some(handler))
        .ok_or_else(|| anyhow!("no {} track", String::from_utf8_lossy(handler)))?;
    track_edits(data, &trak)
}

/// A box's payload span — the bytes after its header, exclusive of nothing.
#[derive(Debug, Clone, Copy)]
struct BoxSpan {
    start: usize,
    end: usize,
}

/// Walk the boxes laid out between `start` and `end`, stopping at the first
/// malformed header rather than guessing past it.
fn boxes(data: &[u8], start: usize, end: usize) -> impl Iterator<Item = ([u8; 4], BoxSpan)> + '_ {
    let mut offset = start;
    let mut seen = 0usize;

    std::iter::from_fn(move || {
        if seen >= MAX_BOXES_SCANNED || offset + BOX_HEADER_LEN > end {
            return None;
        }
        seen += 1;

        let declared = u32::from_be_bytes(data[offset..offset + 4].try_into().ok()?) as usize;
        let mut kind = [0u8; 4];
        kind.copy_from_slice(&data[offset + 4..offset + BOX_HEADER_LEN]);

        let (size, header_len) = match declared {
            // `size == 0` means the box runs to the end of the enclosing span.
            0 => (end - offset, BOX_HEADER_LEN),
            1 => {
                if offset + BOX_HEADER_LEN + LARGE_SIZE_LEN > end {
                    return None;
                }
                let large = offset + BOX_HEADER_LEN;
                let size = u64::from_be_bytes(data[large..large + 8].try_into().ok()?);
                (usize::try_from(size).ok()?, BOX_HEADER_LEN + LARGE_SIZE_LEN)
            }
            n => (n, BOX_HEADER_LEN),
        };

        // A box must at least contain its own header, and must fit the span;
        // anything else would stall or rewind the walk. `checked_add` matters
        // because a 64-bit size can be large enough to wrap the addition, and
        // a wrapped end reads as "fits" and then rewinds `offset`.
        let box_end = offset.checked_add(size)?;
        if size < header_len || box_end > end {
            return None;
        }

        let span = BoxSpan {
            start: offset + header_len,
            end: box_end,
        };
        offset = box_end;
        Some((kind, span))
    })
}

fn find_box(data: &[u8], start: usize, end: usize, kind: &[u8; 4]) -> Option<BoxSpan> {
    boxes(data, start, end)
        .find(|(found, _)| found == kind)
        .map(|(_, span)| span)
}

fn boxes_of_type<'a>(
    data: &'a [u8],
    start: usize,
    end: usize,
    kind: &'a [u8; 4],
) -> impl Iterator<Item = BoxSpan> + 'a {
    boxes(data, start, end)
        .filter(move |(found, _)| found == kind)
        .map(|(_, span)| span)
}

/// A FullBox opens with a one-byte version and three flag bytes.
fn version_of(data: &[u8], span: &BoxSpan) -> Result<u8> {
    data.get(span.start)
        .copied()
        .ok_or_else(|| anyhow!("truncated full box header"))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32> {
    data.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| anyhow!("truncated 32-bit field at {at}"))
}

fn read_u64(data: &[u8], at: usize) -> Result<u64> {
    data.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| anyhow!("truncated 64-bit field at {at}"))
}

/// Returns `(timescale, duration, byte offset of the duration field)`.
fn read_mvhd(data: &[u8], mvhd: &BoxSpan) -> Result<(u32, u64, usize)> {
    // version(1) + flags(3), then creation and modification times whose width
    // follows the version, then timescale and duration.
    let after_flags = mvhd.start + 4;
    match version_of(data, mvhd)? {
        1 => {
            let timescale_at = after_flags + 16;
            let duration_at = timescale_at + 4;
            Ok((
                read_u32(data, timescale_at)?,
                read_u64(data, duration_at)?,
                duration_at,
            ))
        }
        _ => {
            let timescale_at = after_flags + 8;
            let duration_at = timescale_at + 4;
            Ok((
                read_u32(data, timescale_at)?,
                u64::from(read_u32(data, duration_at)?),
                duration_at,
            ))
        }
    }
}

/// `tkhd.duration` — the sum of the track's edits, in the movie timescale, so
/// it already accounts for any empty edit at the head of the track.
fn track_duration(data: &[u8], trak: &BoxSpan) -> Result<u64> {
    match track_duration_field(data, trak)? {
        (at, true) => read_u64(data, at),
        (at, false) => Ok(u64::from(read_u32(data, at)?)),
    }
}

/// Where `tkhd.duration` sits, and whether it is 64 bits wide.
fn track_duration_field(data: &[u8], trak: &BoxSpan) -> Result<(usize, bool)> {
    let tkhd = find_box(data, trak.start, trak.end, b"tkhd")
        .ok_or_else(|| anyhow!("trak has no tkhd box"))?;
    // version(1) + flags(3), creation and modification times, track_id(4),
    // reserved(4), then duration.
    let after_flags = tkhd.start + 4;
    Ok(match version_of(data, &tkhd)? {
        1 => (after_flags + 16 + 8, true),
        _ => (after_flags + 8 + 8, false),
    })
}

/// `mdhd.timescale` and `mdhd.duration`: the unit and length of the media.
fn media_timescale_and_duration(data: &[u8], trak: &BoxSpan) -> Result<(u32, u64)> {
    let mdia = find_box(data, trak.start, trak.end, b"mdia")
        .ok_or_else(|| anyhow!("trak has no mdia box"))?;
    let mdhd = find_box(data, mdia.start, mdia.end, b"mdhd")
        .ok_or_else(|| anyhow!("mdia has no mdhd box"))?;
    // mdhd opens with the same version, times, timescale and duration as mvhd.
    let (timescale, duration, _) = read_mvhd(data, &mdhd)?;
    Ok((timescale, duration))
}

/// The track's `edts/elst` box, if it has one.
fn edit_list(data: &[u8], trak: &BoxSpan) -> Option<BoxSpan> {
    let edts = find_box(data, trak.start, trak.end, b"edts")?;
    find_box(data, edts.start, edts.end, b"elst")
}

/// The track's edits; empty when it has no edit list.
fn track_edits(data: &[u8], trak: &BoxSpan) -> Result<Vec<Edit>> {
    edit_list(data, trak).map_or(Ok(Vec::new()), |elst| read_edits(data, &elst))
}

fn read_edits(data: &[u8], elst: &BoxSpan) -> Result<Vec<Edit>> {
    let wide = version_of(data, elst)? == 1;
    // version(1) + flags(3), entry_count(4), then fixed-size entries.
    let count = read_u32(data, elst.start + 4)? as usize;
    let entry_len = if wide { 20 } else { 12 };
    let first = elst.start + 8;
    let fits = count
        .checked_mul(entry_len)
        .and_then(|len| first.checked_add(len))
        .is_some_and(|end| end <= elst.end);
    ensure!(fits, "elst declares more entries than it holds");
    (0..count)
        .map(|i| {
            let at = first + i * entry_len;
            Ok(if wide {
                Edit {
                    segment_duration: read_u64(data, at)?,
                    media_time: read_u64(data, at + 8)? as i64,
                    media_rate: read_u32(data, at + 16)?,
                }
            } else {
                Edit {
                    segment_duration: u64::from(read_u32(data, at)?),
                    media_time: i64::from(read_u32(data, at + 4)? as i32),
                    media_rate: read_u32(data, at + 8)?,
                }
            })
        })
        .collect()
}

/// `value` as a big-endian field that version 1 boxes make 64 bits wide.
fn field_bytes(value: u64, wide: bool) -> Result<Vec<u8>> {
    if wide {
        return Ok(value.to_be_bytes().to_vec());
    }
    let narrowed =
        u32::try_from(value).map_err(|_| anyhow!("{value} does not fit a version 0 field"))?;
    Ok(narrowed.to_be_bytes().to_vec())
}

/// The `hdlr.handler_type` that says what kind of media a track carries.
fn track_handler(data: &[u8], trak: &BoxSpan) -> Option<[u8; 4]> {
    let mdia = find_box(data, trak.start, trak.end, b"mdia")?;
    let hdlr = find_box(data, mdia.start, mdia.end, b"hdlr")?;
    // version(1) + flags(3) + pre_defined(4), then handler_type.
    let at = hdlr.start + 8;
    data.get(at..at + 4)?.try_into().ok()
}

/// Pull the AudioSpecificConfig out of a sound track's `esds` descriptor.
fn track_audio_specific_config(data: &[u8], trak: &BoxSpan) -> Option<Vec<u8>> {
    let mdia = find_box(data, trak.start, trak.end, b"mdia")?;
    let minf = find_box(data, mdia.start, mdia.end, b"minf")?;
    let stbl = find_box(data, minf.start, minf.end, b"stbl")?;
    let stsd = find_box(data, stbl.start, stbl.end, b"stsd")?;

    // stsd is a FullBox followed by an entry count, then sample entries laid
    // out as ordinary boxes.
    let entries_start = stsd.start + 8;
    for (_, entry) in boxes(data, entries_start, stsd.end) {
        // AudioSampleEntry: reserved(6) + data_reference_index(2), then a
        // version-dependent block of legacy QuickTime sound fields, then the
        // child boxes we are after.
        let Some(version) = data
            .get(entry.start + 8..entry.start + 10)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_be_bytes)
        else {
            continue;
        };
        // Version 0 carries version(2), revision(2), vendor(4), channels(2),
        // sample size(2), compression ID(2), packet size(2) and a 16.16 sample
        // rate(4). Versions 1 and 2 append further QuickTime-era fields.
        let sound_fields = match version {
            1 => 20 + 16,
            2 => 20 + 36,
            _ => 20,
        };
        let children = entry.start + 8 + sound_fields;
        if children >= entry.end {
            continue;
        }
        if let Some(esds) = find_box(data, children, entry.end, b"esds") {
            // esds is a FullBox wrapping an MPEG-4 descriptor tree.
            return audio_specific_config_from_descriptors(data.get(esds.start + 4..esds.end)?);
        }
    }
    None
}

/// Descriptor tags from ISO/IEC 14496-1 that we have to walk through to reach
/// the decoder config.
const TAG_ES_DESCRIPTOR: u8 = 0x03;
const TAG_DECODER_CONFIG_DESCRIPTOR: u8 = 0x04;
const TAG_DECODER_SPECIFIC_INFO: u8 = 0x05;

fn audio_specific_config_from_descriptors(data: &[u8]) -> Option<Vec<u8>> {
    if *data.first()? != TAG_ES_DESCRIPTOR {
        return None;
    }
    let mut at = read_descriptor_length(data, 1)?.1;
    // ES_ID(2), then a flags byte whose bits each add an optional field.
    let flags = *data.get(at + 2)?;
    at += 3;
    if flags & 0x80 != 0 {
        at += 2; // dependsOn_ES_ID
    }
    if flags & 0x40 != 0 {
        at += 1 + usize::from(*data.get(at)?); // URL length prefix, then URL
    }
    if flags & 0x20 != 0 {
        at += 2; // OCR_ES_Id
    }

    if *data.get(at)? != TAG_DECODER_CONFIG_DESCRIPTOR {
        return None;
    }
    at = read_descriptor_length(data, at + 1)?.1;
    // objectTypeIndication(1), streamType/upStream/reserved(1),
    // bufferSizeDB(3), maxBitrate(4), avgBitrate(4).
    at += 13;

    if *data.get(at)? != TAG_DECODER_SPECIFIC_INFO {
        return None;
    }
    let (length, at) = read_descriptor_length(data, at + 1)?;
    data.get(at..at + length).map(<[u8]>::to_vec)
}

/// MPEG-4 descriptor lengths are 7 bits per byte, high bit meaning "another
/// byte follows". Returns `(length, offset just past the length bytes)`.
fn read_descriptor_length(data: &[u8], mut at: usize) -> Option<(usize, usize)> {
    let mut length = 0usize;
    for _ in 0..4 {
        let byte = *data.get(at)?;
        at += 1;
        length = (length << 7) | usize::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((length, at));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap `payload` in a box header of `kind`.
    fn boxed(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    fn mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 4]; // version 0 + flags
        payload.extend_from_slice(&0u32.to_be_bytes()); // creation_time
        payload.extend_from_slice(&0u32.to_be_bytes()); // modification_time
        payload.extend_from_slice(&timescale.to_be_bytes());
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 80]); // rate, volume, matrix, next_track_ID
        boxed(b"mvhd", &payload)
    }

    fn mvhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
        let mut payload = vec![1u8, 0, 0, 0]; // version 1 + flags
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&timescale.to_be_bytes());
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 80]);
        boxed(b"mvhd", &payload)
    }

    fn tkhd_v0(duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&0u32.to_be_bytes()); // creation_time
        payload.extend_from_slice(&0u32.to_be_bytes()); // modification_time
        payload.extend_from_slice(&1u32.to_be_bytes()); // track_ID
        payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 60]);
        boxed(b"tkhd", &payload)
    }

    fn tkhd_v1(duration: u64) -> Vec<u8> {
        let mut payload = vec![1u8, 0, 0, 0];
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 60]);
        boxed(b"tkhd", &payload)
    }

    fn hdlr(handler: &[u8; 4]) -> Vec<u8> {
        let mut payload = vec![0u8; 8]; // version + flags + pre_defined
        payload.extend_from_slice(handler);
        payload.extend_from_slice(&[0u8; 12]); // reserved
        payload.push(0); // empty name
        boxed(b"hdlr", &payload)
    }

    /// A one-byte-length descriptor: tag, length, body.
    fn descriptor(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    /// The same descriptor with the length written in the four-byte form
    /// (`80 80 80 nn`) that ffmpeg's mov muxer actually emits.
    fn descriptor_padded_length(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x80, 0x80, 0x80, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn esds_with(asc: &[u8], descriptor: fn(u8, &[u8]) -> Vec<u8>) -> Vec<u8> {
        let dsi = descriptor(TAG_DECODER_SPECIFIC_INFO, asc);
        let mut decoder_config = vec![0x40, 0x15]; // AAC object type, audio stream
        decoder_config.extend_from_slice(&[0, 0, 0]); // bufferSizeDB
        decoder_config.extend_from_slice(&0u32.to_be_bytes()); // maxBitrate
        decoder_config.extend_from_slice(&0u32.to_be_bytes()); // avgBitrate
        decoder_config.extend_from_slice(&dsi);
        let dcd = descriptor(TAG_DECODER_CONFIG_DESCRIPTOR, &decoder_config);

        let mut es = vec![0x00, 0x01, 0x00]; // ES_ID(2), flags(1) with nothing optional
        es.extend_from_slice(&dcd);
        let esd = descriptor(TAG_ES_DESCRIPTOR, &es);

        let mut payload = vec![0u8; 4]; // FullBox version + flags
        payload.extend_from_slice(&esd);
        boxed(b"esds", &payload)
    }

    fn esds(asc: &[u8]) -> Vec<u8> {
        esds_with(asc, descriptor)
    }

    fn mp4a_stsd(asc_box: Option<Vec<u8>>) -> Vec<u8> {
        let mut entry = vec![0u8; 6]; // reserved
        entry.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
        entry.extend_from_slice(&[0u8; 20]); // version 0 sound fields
        if let Some(child) = asc_box {
            entry.extend_from_slice(&child);
        }
        let sample_entry = boxed(b"mp4a", &entry);

        let mut payload = vec![0u8; 4]; // FullBox version + flags
        payload.extend_from_slice(&1u32.to_be_bytes()); // entry_count
        payload.extend_from_slice(&sample_entry);
        boxed(b"stsd", &payload)
    }

    fn trak(handler: &[u8; 4], tkhd: Vec<u8>, stsd: Option<Vec<u8>>) -> Vec<u8> {
        let mut stbl_payload = Vec::new();
        if let Some(stsd) = stsd {
            stbl_payload.extend_from_slice(&stsd);
        }
        let stbl = boxed(b"stbl", &stbl_payload);
        let minf = boxed(b"minf", &stbl);

        let mut mdia_payload = hdlr(handler);
        mdia_payload.extend_from_slice(&minf);
        let mdia = boxed(b"mdia", &mdia_payload);

        let mut payload = tkhd;
        payload.extend_from_slice(&mdia);
        boxed(b"trak", &payload)
    }

    /// A file shaped like the transcoder's own output: `ftyp`, then a `moov`
    /// whose sound track outlives the picture, then `mdat`.
    fn video_with_longer_audio() -> Vec<u8> {
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(3124), None));
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x08])))),
        ));

        let mut file = boxed(b"ftyp", b"isom\0\0\x02\0isom");
        file.extend_from_slice(&boxed(b"moov", &moov));
        file.extend_from_slice(&boxed(b"mdat", &[0u8; 32]));
        file
    }

    #[test]
    fn reads_the_movie_and_track_durations() {
        let facts = read_movie_facts(&video_with_longer_audio()).unwrap();
        assert_eq!(facts.timescale, 1000);
        assert_eq!(facts.duration, 3135);
        assert_eq!(facts.video_duration, Some(3124));
        assert!(facts.has_audio_track);
    }

    #[test]
    fn overhang_is_how_far_the_movie_outlives_the_picture() {
        // The defect this module exists for: 11 ms of movie with no video
        // sample behind it, which a looping player spends holding a frame.
        let facts = read_movie_facts(&video_with_longer_audio()).unwrap();
        assert_eq!(facts.video_overhang(), 11);
    }

    #[test]
    fn clamping_the_movie_duration_removes_the_overhang() {
        let mut data = video_with_longer_audio();
        let before = data.len();
        let video = read_movie_facts(&data).unwrap().video_duration.unwrap();

        assert_eq!(write_movie_duration(&mut data, video).unwrap(), 3135);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.duration, 3124);
        assert_eq!(facts.video_overhang(), 0);
        // Nothing may move: a rewritten length would break every chunk offset
        // and undo the faststart layout.
        assert_eq!(data.len(), before);
        // The audio track keeps every sample it had; only the movie header
        // stopped claiming to run past the picture.
        assert!(facts.has_audio_track);
    }

    #[test]
    fn reads_and_writes_64_bit_movie_headers() {
        let mut moov = mvhd_v1(90_000, 5_000_000_000);
        moov.extend_from_slice(&trak(b"vide", tkhd_v1(4_000_000_000), None));
        let mut data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.duration, 5_000_000_000);
        assert_eq!(facts.video_duration, Some(4_000_000_000));

        write_movie_duration(&mut data, 4_000_000_000).unwrap();
        assert_eq!(read_movie_facts(&data).unwrap().duration, 4_000_000_000);
    }

    #[test]
    fn reads_the_audio_specific_config() {
        let facts = read_movie_facts(&video_with_longer_audio()).unwrap();
        assert_eq!(facts.audio_specific_config, Some(vec![0x12, 0x08]));
        assert!(facts.has_usable_audio_config());
    }

    #[test]
    fn accepts_the_five_byte_sbr_signalled_config() {
        // ffmpeg's native AAC encoder appends an explicit "SBR absent" marker.
        // It is not a broken config, so the usability check must not reject it.
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(3124), None));
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x08, 0x56, 0xe5, 0x00])))),
        ));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(
            facts.audio_specific_config,
            Some(vec![0x12, 0x08, 0x56, 0xe5, 0x00])
        );
        assert!(facts.has_usable_audio_config());
    }

    #[test]
    fn a_sound_track_without_a_decoder_config_is_not_usable() {
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(b"soun", tkhd_v0(3135), Some(mp4a_stsd(None))));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.audio_specific_config, None);
        assert!(!facts.has_usable_audio_config());
    }

    #[test]
    fn a_truncated_esds_full_box_is_not_a_usable_decoder_config() {
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(boxed(b"esds", &[])))),
        ));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.audio_specific_config, None);
        assert!(!facts.has_usable_audio_config());
    }

    #[test]
    fn a_file_with_no_audio_track_needs_no_decoder_config() {
        let mut moov = mvhd_v0(1000, 2000);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(2000), None));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert!(!facts.has_audio_track);
        assert!(facts.has_usable_audio_config());
        assert_eq!(facts.video_overhang(), 0);
    }

    #[test]
    fn a_movie_with_no_video_track_has_nothing_to_clamp_to() {
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x08])))),
        ));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.video_duration, None);
        assert_eq!(facts.video_overhang(), 0);
    }

    #[test]
    fn non_mp4_bytes_are_an_error_rather_than_a_guess() {
        assert!(read_movie_facts(b"not an mp4 at all").is_err());
        assert!(read_movie_facts(&[]).is_err());
    }

    #[test]
    fn a_box_that_overruns_its_parent_stops_the_walk() {
        // A `moov` whose child claims more bytes than the parent holds must
        // not be read as a valid header.
        let mut moov = mvhd_v0(1000, 1000);
        let overrun = u32::MAX.to_be_bytes();
        moov[0..4].copy_from_slice(&overrun);
        let data = boxed(b"moov", &moov);

        assert!(read_movie_facts(&data).is_err());
    }

    #[test]
    fn clamps_only_when_the_movie_outlives_a_measured_picture() {
        let facts = read_movie_facts(&video_with_longer_audio()).unwrap();
        assert_eq!(facts.clamped_movie_duration(), Some(3124));
    }

    #[test]
    fn a_long_audio_tail_is_not_mistaken_for_muxing_overhang() {
        let facts = MovieFacts {
            timescale: 1000,
            duration: 6037,
            video_duration: Some(1023),
            has_audio_track: true,
            audio_specific_config: Some(vec![0x12, 0x08]),
        };

        assert_eq!(facts.clamped_movie_duration(), None);
    }

    #[test]
    fn clamp_overhang_limit_is_inclusive() {
        let mut facts = MovieFacts {
            timescale: 1000,
            duration: 1250,
            video_duration: Some(1000),
            has_audio_track: true,
            audio_specific_config: Some(vec![0x12, 0x08]),
        };

        assert_eq!(facts.clamped_movie_duration(), Some(1000));
        facts.duration += 1;
        assert_eq!(facts.clamped_movie_duration(), None);
    }

    #[test]
    fn a_movie_that_already_ends_with_the_picture_is_left_alone() {
        let mut moov = mvhd_v0(1000, 2000);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(2000), None));
        let data = boxed(b"moov", &moov);

        assert_eq!(
            read_movie_facts(&data).unwrap().clamped_movie_duration(),
            None
        );
    }

    #[test]
    fn a_video_track_of_no_measured_length_is_never_clamped_to() {
        // A .ts whose video stream carried no decodable frames yields a
        // zero-duration video track. Clamping to it would publish a
        // zero-length movie, so there is nothing to correct here.
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(0), None));
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x08])))),
        ));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.video_duration, Some(0));
        assert_eq!(facts.clamped_movie_duration(), None);
    }

    #[test]
    fn a_sound_only_movie_has_nothing_to_clamp_to() {
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x08])))),
        ));
        let data = boxed(b"moov", &moov);

        assert_eq!(
            read_movie_facts(&data).unwrap().clamped_movie_duration(),
            None
        );
    }

    #[test]
    fn reads_the_config_through_ffmpegs_padded_descriptor_lengths() {
        // ffmpeg's mov muxer writes every descriptor length in the four-byte
        // form, so `05 80 80 80 02 12 08` is what a real remux produces. The
        // compact form the other fixtures use never appears in our output.
        let mut moov = mvhd_v0(1000, 3135);
        moov.extend_from_slice(&trak(b"vide", tkhd_v0(3124), None));
        moov.extend_from_slice(&trak(
            b"soun",
            tkhd_v0(3135),
            Some(mp4a_stsd(Some(esds_with(
                &[0x12, 0x08],
                descriptor_padded_length,
            )))),
        ));
        let data = boxed(b"moov", &moov);

        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.audio_specific_config, Some(vec![0x12, 0x08]));
        assert!(facts.has_usable_audio_config());
    }

    #[test]
    fn a_64_bit_box_size_that_would_wrap_the_walk_stops_it() {
        // `size == 1` puts the real size in the following 64 bits. A value
        // that close to the address space wraps `offset + size`, and a
        // wrapped end reads as "fits" and then rewinds the walk.
        let mut moov = Vec::new();
        moov.extend_from_slice(&1u32.to_be_bytes());
        moov.extend_from_slice(b"mvhd");
        moov.extend_from_slice(&u64::MAX.to_be_bytes());
        moov.extend_from_slice(&[0u8; 96]);
        let data = boxed(b"moov", &moov);

        assert!(read_movie_facts(&data).is_err());
    }

    fn mdhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&0u32.to_be_bytes()); // creation_time
        payload.extend_from_slice(&0u32.to_be_bytes()); // modification_time
        payload.extend_from_slice(&timescale.to_be_bytes());
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 4]); // language, pre_defined
        boxed(b"mdhd", &payload)
    }

    fn mdhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
        let mut payload = vec![1u8, 0, 0, 0];
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&0u64.to_be_bytes());
        payload.extend_from_slice(&timescale.to_be_bytes());
        payload.extend_from_slice(&duration.to_be_bytes());
        payload.extend_from_slice(&[0u8; 4]);
        boxed(b"mdhd", &payload)
    }

    fn edts_v0(edits: &[(u32, i32)]) -> Vec<u8> {
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&(edits.len() as u32).to_be_bytes());
        for (duration, media_time) in edits {
            payload.extend_from_slice(&duration.to_be_bytes());
            payload.extend_from_slice(&media_time.to_be_bytes());
            payload.extend_from_slice(&NORMAL_MEDIA_RATE.to_be_bytes());
        }
        boxed(b"edts", &boxed(b"elst", &payload))
    }

    fn edts_v1(edits: &[(u64, i64)]) -> Vec<u8> {
        let mut payload = vec![1u8, 0, 0, 0];
        payload.extend_from_slice(&(edits.len() as u32).to_be_bytes());
        for (duration, media_time) in edits {
            payload.extend_from_slice(&duration.to_be_bytes());
            payload.extend_from_slice(&media_time.to_be_bytes());
            payload.extend_from_slice(&NORMAL_MEDIA_RATE.to_be_bytes());
        }
        boxed(b"edts", &boxed(b"elst", &payload))
    }

    /// A track laid out the way ffmpeg writes one: `tkhd`, `edts`, `mdia`.
    fn edited_trak(
        handler: &[u8; 4],
        tkhd: Vec<u8>,
        edts: Option<Vec<u8>>,
        mdhd: Vec<u8>,
        stsd: Option<Vec<u8>>,
    ) -> Vec<u8> {
        let stbl = boxed(b"stbl", &stsd.unwrap_or_default());
        let minf = boxed(b"minf", &stbl);
        let mut mdia = mdhd;
        mdia.extend_from_slice(&hdlr(handler));
        mdia.extend_from_slice(&minf);
        let mut payload = tkhd;
        payload.extend_from_slice(&edts.unwrap_or_default());
        payload.extend_from_slice(&boxed(b"mdia", &mdia));
        boxed(b"trak", &payload)
    }

    fn movie(moov: Vec<u8>) -> Vec<u8> {
        let mut file = boxed(b"ftyp", b"isom\0\0\x02\0isom");
        file.extend_from_slice(&boxed(b"moov", &moov));
        file.extend_from_slice(&boxed(b"mdat", &[0xAA; 32]));
        file
    }

    /// The remux of a classic derivative after both streams restarted at
    /// their first packet, with ffmpeg 4.4's numbers: a 1 ms movie timescale,
    /// B-frames behind a 2-frame video edit, and 44.1 kHz sound that starts
    /// with 3008 silent samples and runs 25 ms past the picture.
    fn restarted_remux(video_edits: &[(u32, i32)], sound_edits: Option<&[(u32, i32)]>) -> Vec<u8> {
        let mut moov = mvhd_v0(1000, 6525);
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v0(6500),
            Some(edts_v0(video_edits)),
            mdhd_v0(90_000, 585_000),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v0(6525),
            sound_edits.map(edts_v0),
            mdhd_v0(44_100, 287_744),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x10])))),
        ));
        movie(moov)
    }

    fn sound_track_duration(data: &[u8]) -> u64 {
        let moov = find_box(data, 0, data.len(), b"moov").unwrap();
        let trak = boxes_of_type(data, moov.start, moov.end, b"trak")
            .find(|trak| track_handler(data, trak) == Some(*b"soun"))
            .unwrap();
        track_duration(data, &trak).unwrap()
    }

    fn edit(segment_duration: u64, media_time: i64) -> Edit {
        Edit {
            segment_duration,
            media_time,
            media_rate: NORMAL_MEDIA_RATE,
        }
    }

    #[test]
    fn skipping_priming_points_the_sound_edit_past_it() {
        let mut data = restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)]));
        let before = data.clone();

        skip_audio_priming(&mut data, 3008, 44_100).unwrap();

        // 3008 samples is 68.2 ms, rounded up to 69 movie ticks: the edit
        // plays the rest of the media, from the first audible sample.
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6456, 3008)]);
        assert_eq!(sound_track_duration(&data), 6456);
        // The picture is untouched and now the longest track, so the movie
        // ends with it and there is no overhang left to clamp.
        assert_eq!(track_edits_of(&data, b"vide").unwrap(), [edit(6500, 6000)]);
        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.duration, 6500);
        assert_eq!(facts.video_duration, Some(6500));
        assert_eq!(facts.clamped_movie_duration(), None);
        assert!(facts.has_usable_audio_config());
        // Fixed-width fields only: the length and the media bytes stay put.
        assert_eq!(data.len(), before.len());
        assert_eq!(data[data.len() - 32..], before[before.len() - 32..]);
    }

    #[test]
    fn a_64_bit_layout_gets_the_edit_ffmpeg_writes_for_the_same_skip() {
        // ffmpeg 9 with a 90 kHz movie timescale: when it was made to start
        // the same sound 3008 samples early, it wrote 581094 here itself.
        let mut moov = mvhd_v1(90_000, 587_233);
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v1(585_000),
            Some(edts_v1(&[(585_000, 6000)])),
            mdhd_v1(90_000, 585_000),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v1(587_233),
            Some(edts_v1(&[(587_233, 0)])),
            mdhd_v1(44_100, 287_744),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x10])))),
        ));
        let mut data = movie(moov);

        skip_audio_priming(&mut data, 3008, 44_100).unwrap();

        assert_eq!(
            track_edits_of(&data, b"soun").unwrap(),
            [edit(581_094, 3008)]
        );
        assert_eq!(sound_track_duration(&data), 581_094);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 585_000);
    }

    #[test]
    fn a_sound_track_that_outlives_the_picture_still_sets_the_movie_length() {
        let mut data = restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)]));
        // 441 samples is 10 ms: the sound still ends 15 ms after the picture.
        skip_audio_priming(&mut data, 441, 44_100).unwrap();
        assert_eq!(sound_track_duration(&data), 6515);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 6515);
    }

    #[test]
    fn writes_nothing_unless_both_streams_were_restarted() {
        let cases: [(&str, Vec<u8>, u64, u32); 9] = [
            (
                "picture still delayed by an empty edit",
                restarted_remux(&[(23, -1), (6500, 6000)], Some(&[(6525, 0)])),
                3008,
                44_100,
            ),
            (
                "sound already skips priming",
                restarted_remux(&[(6500, 6000)], Some(&[(6525, 1024)])),
                3008,
                44_100,
            ),
            (
                "sound has more than one edit",
                restarted_remux(&[(6500, 6000)], Some(&[(10, -1), (6515, 0)])),
                3008,
                44_100,
            ),
            (
                "sound has no edit list",
                restarted_remux(&[(6500, 6000)], None),
                3008,
                44_100,
            ),
            (
                "media timescale is not the sample rate",
                restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)])),
                3008,
                48_000,
            ),
            (
                "nothing to skip",
                restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)])),
                0,
                44_100,
            ),
            (
                "skip covers the whole sound",
                restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)])),
                287_744,
                44_100,
            ),
            (
                "no picture",
                {
                    let mut moov = mvhd_v0(1000, 6525);
                    moov.extend_from_slice(&edited_trak(
                        b"soun",
                        tkhd_v0(6525),
                        Some(edts_v0(&[(6525, 0)])),
                        mdhd_v0(44_100, 287_744),
                        None,
                    ));
                    movie(moov)
                },
                3008,
                44_100,
            ),
            ("not an mp4", b"not an mp4 at all".to_vec(), 3008, 44_100),
        ];
        for (case, mut data, samples, rate) in cases {
            let before = data.clone();
            for skip in [skip_audio_priming, skip_audio_priming_and_padding] {
                assert!(skip(&mut data, samples, rate).is_err(), "{case}");
                assert_eq!(data, before, "{case}");
            }
        }
    }

    /// An encoded 6 s clip after both streams restarted, as ffmpeg 4.4
    /// remuxes it from the `.ts`: 1024 samples of priming, 264600 of sound
    /// and 616 of end padding, in a 1 ms movie timescale.
    fn restarted_encode() -> Vec<u8> {
        let mut moov = mvhd_v0(1000, 6038);
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v0(6000),
            Some(edts_v0(&[(6000, 0)])),
            mdhd_v0(90_000, 540_000),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v0(6038),
            Some(edts_v0(&[(6038, 0)])),
            mdhd_v0(44_100, 266_240),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x10])))),
        ));
        movie(moov)
    }

    #[test]
    fn skipping_priming_and_padding_ends_the_sound_with_the_picture() {
        let mut data = restarted_encode();
        let before = data.clone();

        skip_audio_priming_and_padding(&mut data, 1024, 44_100).unwrap();

        // The sound plays samples 1024 to 265624, exactly the 6 s it was
        // encoded from, and ends with the picture instead of 14 ms after it.
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6000, 1024)]);
        assert_eq!(sound_track_duration(&data), 6000);
        assert_eq!(track_edits_of(&data, b"vide").unwrap(), [edit(6000, 0)]);
        let facts = read_movie_facts(&data).unwrap();
        assert_eq!(facts.duration, 6000);
        assert_eq!(facts.clamped_movie_duration(), None);
        assert_eq!(data.len(), before.len());
        assert_eq!(data[data.len() - 32..], before[before.len() - 32..]);

        // #430's edit keeps the padding.
        let mut data = restarted_encode();
        skip_audio_priming(&mut data, 1024, 44_100).unwrap();
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6014, 1024)]);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 6014);
    }

    #[test]
    fn a_90_khz_movie_ends_its_sound_with_the_picture_to_the_tick() {
        // The same clip as ffmpeg 9 remuxes it, in a 90 kHz movie timescale.
        let mut moov = mvhd_v1(90_000, 543_347);
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v1(540_000),
            Some(edts_v1(&[(540_000, 0)])),
            mdhd_v1(90_000, 540_000),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v1(543_347),
            Some(edts_v1(&[(543_347, 0)])),
            mdhd_v1(44_100, 266_240),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x10])))),
        ));
        let mut data = movie(moov);

        skip_audio_priming_and_padding(&mut data, 1024, 44_100).unwrap();

        assert_eq!(
            track_edits_of(&data, b"soun").unwrap(),
            [edit(540_000, 1024)]
        );
        assert_eq!(sound_track_duration(&data), 540_000);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 540_000);
    }

    /// A restarted remux with `picture` ms of video and `sound` ms of 44.1 kHz
    /// sound, in a 1 ms movie timescale.
    fn restarted_clip(picture: u32, sound: u32) -> Vec<u8> {
        let mut moov = mvhd_v0(1000, picture.max(sound));
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v0(picture),
            Some(edts_v0(&[(picture, 0)])),
            mdhd_v0(90_000, picture * 90),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v0(sound),
            Some(edts_v0(&[(sound, 0)])),
            mdhd_v0(44_100, sound * 441 / 10),
            Some(mp4a_stsd(Some(esds(&[0x12, 0x10])))),
        ));
        movie(moov)
    }

    #[test]
    fn sound_that_ends_before_the_picture_or_long_after_it_keeps_its_end() {
        // 3008 samples is 69 ms: the rest ends before the picture, and is not
        // lengthened to meet it.
        let mut data = restarted_remux(&[(6500, 6000)], Some(&[(6525, 0)]));
        skip_audio_priming_and_padding(&mut data, 3008, 44_100).unwrap();
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6456, 3008)]);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 6500);

        // One sample is skipped in a whole tick. A rest of 250 ms past the
        // picture is still muxing overhang; 251 ms is sound the clip carries
        // on purpose, as for the movie duration clamp.
        let mut data = restarted_clip(6000, 6251);
        skip_audio_priming_and_padding(&mut data, 1, 44_100).unwrap();
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6000, 1)]);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 6000);

        let mut data = restarted_clip(6000, 6252);
        skip_audio_priming_and_padding(&mut data, 1, 44_100).unwrap();
        assert_eq!(track_edits_of(&data, b"soun").unwrap(), [edit(6251, 1)]);
        assert_eq!(read_movie_facts(&data).unwrap().duration, 6251);
    }

    #[test]
    fn a_skip_that_does_not_fit_a_version_0_edit_writes_nothing() {
        // One tick per second everywhere, so the only problem is that the
        // skip itself is wider than a version 0 `media_time` can hold.
        let mut moov = mvhd_v0(1, 6525);
        moov.extend_from_slice(&edited_trak(
            b"vide",
            tkhd_v0(6500),
            None,
            mdhd_v0(90_000, 585_000),
            None,
        ));
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v0(4_000_000_000),
            Some(edts_v0(&[(4_000_000_000, 0)])),
            mdhd_v1(1, 5_000_000_000),
            None,
        ));
        let mut data = movie(moov);
        let before = data.clone();
        let error = skip_audio_priming(&mut data, 3_000_000_000, 1).unwrap_err();
        assert!(error.to_string().contains("version 0 elst"), "{error}");
        assert_eq!(data, before);
    }

    #[test]
    fn reads_edit_lists_of_either_width_and_rejects_overrunning_counts() {
        let data = restarted_remux(&[(23, -1), (6500, 6000)], Some(&[(6525, 0)]));
        assert_eq!(
            track_edits_of(&data, b"vide").unwrap(),
            [edit(23, EMPTY_EDIT), edit(6500, 6000)]
        );
        // An entry count larger than the box holds must not read past it.
        let mut elst = vec![0u8; 4];
        elst.extend_from_slice(&1000u32.to_be_bytes());
        let mut moov = mvhd_v0(1000, 10);
        moov.extend_from_slice(&edited_trak(
            b"soun",
            tkhd_v0(10),
            Some(boxed(b"edts", &boxed(b"elst", &elst))),
            mdhd_v0(44_100, 441),
            None,
        ));
        assert!(track_edits_of(&movie(moov), b"soun").is_err());
    }

    #[test]
    fn descriptor_lengths_spanning_multiple_bytes_are_decoded() {
        // 0x81 0x00 is the four-byte-capable form of the value 128.
        assert_eq!(read_descriptor_length(&[0x81, 0x00], 0), Some((128, 2)));
        assert_eq!(read_descriptor_length(&[0x05], 0), Some((5, 1)));
        // A run of continuation bytes with no terminator is malformed.
        assert_eq!(read_descriptor_length(&[0x80; 8], 0), None);
    }
}
