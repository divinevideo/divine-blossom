// ABOUTME: Find AAC encoder priming that an MP4 remux must skip with an edit list
// ABOUTME: Classic Vines never signal theirs; a .ts carries any as sound before the picture

//! Why this exists (issue #430)
//!
//! Vine's original files open their sound with 1984 samples (45 ms) of exact
//! digital silence: AAC encoder priming that the file never signals, with no
//! audio edit list and no `iTunSMPB`. Players play it as sound, so a classic
//! Vine goes quiet for ~45 ms at every loop. Since #400 classics are packaged
//! by stream copy only, so the samples cannot be dropped by re-encoding.
//! Instead the MP4 remux points the sound track's edit list past them, which
//! is how MP4 signals priming; see [`crate::mp4::skip_audio_priming`].
//!
//! Detection reads the `.ts` the MP4 is remuxed from, so it covers fresh
//! packaging and `/backfill-fmp4` of older derivatives alike. What it measures
//! is the silence between the first picture and the first sound:
//!
//! - A stream copy of a Vine original starts picture and sound together, so
//!   that silence is the original's 45 ms run of zeros.
//! - A derivative encoded before #400 carries its own encoder's 1024 samples of
//!   priming ahead of the picture, at a negative offset in the `.ts`, and then
//!   the original's 45 ms. Both are skipped, and the picture loses the 23 ms
//!   empty edit that kept it in step with the first part.
//! - Priming that a source did signal ends up ahead of the picture in the
//!   `.ts` too, so it never counts as silence in the picture.
//!
//! Scope: detection runs for every copy-only remux. Copy-only is an encoding
//! permission, not provenance: besides classic Vines and legacy records it
//! covers uploads sent with `X-Divine-Video-Processing: copy-only`. Exact
//! digital silence of 10–80 ms that such an upload opens with on purpose looks
//! the same as priming, so it is skipped too and the sound plays that much
//! earlier against the picture. That retiming is accepted.
//!
//! Priming that a `.ts` carries ahead of the picture
//!
//! Allow-encode remuxes use [`ahead_of_picture`] instead. Sound the transcoder
//! encodes opens with its AAC encoder's 1024 samples of priming, and an
//! upload's stream-copied sound with its own. An MP4 signals that priming with
//! an edit list, but a `.ts` cannot: it carries the priming as sound ahead of
//! the picture. A plain remux to MP4 then plays it, and delays the picture by
//! as much with an empty edit: 21–23 ms of silence and no picture at the start
//! of every file, at every seam of a player that loops it or plays files back
//! to back. The start times alone say how many samples that is, so the remux
//! skips exactly those, and sound and picture start together as before.

use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::path::Path;
use tokio::process::Command;

/// How much sound to decode from the start of the track. It covers the longest
/// lead-in treated as priming plus sound that starts before the picture, such
/// as a pre-#400 derivative's own 23 ms of encoder priming.
const WINDOW_SECONDS: &str = "0.15";
/// Shortest run of exact zeros treated as priming: under half an AAC frame
/// at 44.1 kHz. Shorter runs are ordinary quiet starts.
const MIN_SILENCE_MS: f64 = 10.0;
/// Longest silence between the first picture and the first sound that is
/// still treated as priming. Across 195 classics the silence inside a loop
/// was 30–50 ms for most and 56–77 ms for 14 of them; the 5 with 91–315 ms
/// are silent intros that belong to the clip, so they are left alone.
const MAX_LEAD_IN_MS: f64 = 80.0;
/// Most sound ahead of the picture that [`ahead_of_picture`] skips: two AAC
/// frames. The priming in it is at most one frame: ffmpeg's encoder primes
/// 1024 samples, and stream copies are admitted with no more (`media_reuse`).
/// The rest is sound that the source starts before its first picture, which
/// plays over no picture. A longer lead is left as it is.
const MAX_PRIMING_AHEAD_OF_PICTURE: u64 = 2048;

/// Unsignalled priming found at the start of a sound track.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrimingSkip {
    /// Samples to skip, counted from the sound track's first sample.
    pub samples: u64,
    /// The track's sample rate, which ffmpeg also uses as its MP4 timescale.
    pub sample_rate: u32,
}

/// Where each stream starts in the `.ts`, and how its sound is laid out.
#[derive(Debug, Clone, Copy, PartialEq)]
struct StreamLayout {
    audio_start: f64,
    video_start: f64,
    sample_rate: u32,
    channels: usize,
}

/// Look for unsignalled priming at the start of `ts`'s sound track. Decodes at
/// most [`WINDOW_SECONDS`] of sound, so it costs a few milliseconds.
pub(crate) async fn detect(ts: &Path) -> Result<Option<PrimingSkip>> {
    let Some(layout) = probe_layout(ts).await? else {
        return Ok(None);
    };
    let decoded = crate::media_command::output(
        Command::new("ffmpeg")
            .args(["-v", "error", "-nostdin", "-i"])
            .arg(ts)
            .args(["-map", "0:a:0", "-t", WINDOW_SECONDS, "-f", "f32le", "-"]),
        crate::media_command::PROBE_TIMEOUT,
    )
    .await?;
    ensure!(decoded.status.success(), "Priming decode failed");
    let (silent, decoded) = leading_silent_frames(&decoded.stdout, layout.channels);
    Ok(plan(&layout, silent, decoded))
}

/// The priming that `ts`'s sound carries ahead of its picture. Reads stream
/// start times only, so it decodes nothing.
pub(crate) async fn ahead_of_picture(ts: &Path) -> Result<Option<PrimingSkip>> {
    Ok(probe_layout(ts).await?.as_ref().and_then(lead))
}

async fn probe_layout(ts: &Path) -> Result<Option<StreamLayout>> {
    let probe = crate::media_command::output(
        Command::new("ffprobe")
            .args(["-v", "error", "-of", "json", "-show_entries"])
            .arg("stream=codec_type,start_time,sample_rate,channels")
            .arg(ts),
        crate::media_command::PROBE_TIMEOUT,
    )
    .await?;
    ensure!(probe.status.success(), "Priming probe failed");
    let probe: Value = serde_json::from_slice(&probe.stdout).context("Parse priming probe")?;
    Ok(stream_layout(&probe))
}

/// The sound ahead of the picture, as samples to skip, when it is no more
/// than priming could be.
fn lead(layout: &StreamLayout) -> Option<PrimingSkip> {
    let samples =
        ((layout.video_start - layout.audio_start) * f64::from(layout.sample_rate)).round();
    (1.0..=MAX_PRIMING_AHEAD_OF_PICTURE as f64)
        .contains(&samples)
        .then_some(PrimingSkip {
            samples: samples as u64,
            sample_rate: layout.sample_rate,
        })
}

/// One video and one sound stream with known start times, or `None`.
fn stream_layout(probe: &Value) -> Option<StreamLayout> {
    let streams = probe["streams"].as_array()?;
    let of_type = |kind: &str| -> Vec<&Value> {
        streams.iter().filter(|s| s["codec_type"] == kind).collect()
    };
    let (video, audio) = (of_type("video"), of_type("audio"));
    let ([video], [audio]) = (video.as_slice(), audio.as_slice()) else {
        return None;
    };
    let start = |stream: &Value| {
        stream["start_time"]
            .as_str()?
            .parse::<f64>()
            .ok()
            .filter(|t| t.is_finite())
    };
    Some(StreamLayout {
        audio_start: start(audio)?,
        video_start: start(video)?,
        sample_rate: audio["sample_rate"]
            .as_str()?
            .parse()
            .ok()
            .filter(|rate| *rate > 0)?,
        channels: audio["channels"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=8).contains(n))?,
    })
}

/// `(leading frames that are exactly zero on every channel, frames decoded)`
/// for interleaved 32-bit float PCM.
fn leading_silent_frames(pcm: &[u8], channels: usize) -> (u64, u64) {
    let frame_bytes = 4 * channels.max(1);
    let mut frames = pcm.chunks_exact(frame_bytes);
    let silent = frames
        .by_ref()
        .take_while(|frame| {
            frame
                .chunks_exact(4)
                .all(|s| f32::from_le_bytes([s[0], s[1], s[2], s[3]]) == 0.0)
        })
        .count();
    (silent as u64, (pcm.len() / frame_bytes) as u64)
}

/// Decide whether `silent` leading frames of sound are priming to skip.
fn plan(layout: &StreamLayout, silent: u64, decoded: u64) -> Option<PrimingSkip> {
    // A run that fills the whole window is at least that long: a silent intro
    // or a silent track, not priming.
    if silent == 0 || silent >= decoded {
        return None;
    }
    let silence_ms = silent as f64 * 1000.0 / f64::from(layout.sample_rate);
    // Silence in the picture: sound that starts after the picture adds to the
    // run of zeros, and zeros ahead of the picture are not heard.
    let lead_in_ms = (layout.audio_start - layout.video_start) * 1000.0 + silence_ms;
    (silence_ms >= MIN_SILENCE_MS && (MIN_SILENCE_MS..=MAX_LEAD_IN_MS).contains(&lead_in_ms))
        .then_some(PrimingSkip {
            samples: silent,
            sample_rate: layout.sample_rate,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A stream copy of a Vine original: picture and sound start together.
    fn copied_original() -> StreamLayout {
        StreamLayout {
            audio_start: 1.4,
            video_start: 1.4,
            sample_rate: 44100,
            channels: 2,
        }
    }

    /// A derivative encoded before #400: its encoder's 1024 samples of
    /// priming sit ahead of the picture.
    fn encoded_derivative() -> StreamLayout {
        StreamLayout {
            audio_start: 1.443444,
            video_start: 1.466667,
            ..copied_original()
        }
    }

    fn pcm(frames: &[[f32; 2]]) -> Vec<u8> {
        frames
            .iter()
            .flat_map(|frame| frame.iter().flat_map(|s| s.to_le_bytes()))
            .collect()
    }

    #[test]
    fn a_vine_originals_45_ms_of_zeros_is_skipped() {
        // 1984 samples is what every sampled Vine original opens with.
        assert_eq!(
            plan(&copied_original(), 1984, 6615),
            Some(PrimingSkip {
                samples: 1984,
                sample_rate: 44100
            })
        );
    }

    #[test]
    fn an_encoded_derivative_skips_its_own_priming_and_the_originals() {
        // 3008 = 1024 samples of the old encoder's priming + Vine's 1984. Only
        // 45 ms of that is in the picture, so it is priming, not an intro.
        assert_eq!(
            plan(&encoded_derivative(), 3008, 6615).map(|skip| skip.samples),
            Some(3008)
        );
    }

    #[test]
    fn sound_that_starts_after_the_picture_counts_toward_the_lead_in() {
        // An original whose sound starts 13 ms late and then has 45 ms of
        // zeros leaves a 58 ms gap at every loop.
        let late = StreamLayout {
            audio_start: 1.413,
            ..copied_original()
        };
        assert_eq!(plan(&late, 1984, 6615).map(|skip| skip.samples), Some(1984));
        // 1984 zeros after a 40 ms late start is 85 ms of silence: an intro.
        let later = StreamLayout {
            audio_start: 1.44,
            ..copied_original()
        };
        assert_eq!(plan(&later, 1984, 6615), None);
    }

    #[test]
    fn lead_in_bounds_are_10_to_80_ms_inclusive() {
        let layout = StreamLayout {
            sample_rate: 48000,
            ..copied_original()
        };
        // 480 samples = 10 ms and 3840 samples = 80 ms at 48 kHz.
        assert_eq!(plan(&layout, 479, 7200), None);
        assert!(plan(&layout, 480, 7200).is_some());
        assert!(plan(&layout, 3840, 7200).is_some());
        assert_eq!(plan(&layout, 3841, 7200), None);
    }

    #[test]
    fn a_real_silent_intro_is_left_alone() {
        // 8640 samples (196 ms): a clip that opens with its own silence.
        assert_eq!(plan(&copied_original(), 8640, 8641), None);
        assert_eq!(plan(&encoded_derivative(), 4600, 6615), None);
    }

    #[test]
    fn zeros_that_fill_the_whole_window_are_left_alone() {
        assert_eq!(plan(&copied_original(), 3000, 3000), None);
        assert_eq!(plan(&copied_original(), 0, 0), None);
    }

    #[test]
    fn sound_without_leading_zeros_is_left_alone() {
        assert_eq!(plan(&copied_original(), 0, 6615), None);
    }

    #[test]
    fn signalled_priming_ahead_of_the_picture_is_not_silence_in_it() {
        // A source that signals its 1024 samples of priming: the `.ts` puts
        // them 23 ms ahead of the picture, so the picture hears 0.2 ms.
        assert_eq!(plan(&encoded_derivative(), 1034, 6615), None);
        // Nor does a short run count just because the sound starts late.
        let late = StreamLayout {
            audio_start: 1.45,
            ..copied_original()
        };
        assert_eq!(plan(&late, 100, 6615), None);
    }

    /// A `.ts` that ffmpeg 4.4 encoded: its AAC encoder's priming starts the
    /// sound 2090 ticks of 90 kHz ahead of the picture.
    fn encoded_ts(sample_rate: u32) -> StreamLayout {
        StreamLayout {
            audio_start: 1.4,
            video_start: 1.4 + 1024.0 / f64::from(sample_rate),
            sample_rate,
            channels: 2,
        }
    }

    #[test]
    fn the_encoders_priming_ahead_of_the_picture_is_skipped() {
        // ffprobe prints start times to the microsecond: 1.423222 at 44.1 kHz.
        let printed = StreamLayout {
            video_start: 1.423222,
            ..encoded_ts(44_100)
        };
        for layout in [printed, encoded_ts(44_100), encoded_ts(48_000)] {
            assert_eq!(
                lead(&layout),
                Some(PrimingSkip {
                    samples: 1024,
                    sample_rate: layout.sample_rate
                }),
                "{layout:?}"
            );
        }
    }

    #[test]
    fn only_the_sound_ahead_of_the_picture_is_skipped() {
        // A source whose sound starts 5 ms after its picture keeps that gap:
        // 220 of the 1024 samples of priming still play before it.
        let late = StreamLayout {
            audio_start: 1.4 + 220.0 / 44_100.0,
            ..encoded_ts(44_100)
        };
        assert_eq!(lead(&late).map(|skip| skip.samples), Some(804));
        // Sound that starts with or after the picture has nothing ahead of it.
        assert_eq!(lead(&copied_original()), None);
        let later = StreamLayout {
            audio_start: 1.45,
            ..encoded_ts(44_100)
        };
        assert_eq!(lead(&later), None);
    }

    #[test]
    fn a_lead_longer_than_two_frames_is_left_alone() {
        let ahead = |samples: f64| StreamLayout {
            audio_start: 1.4 - samples / 48_000.0,
            video_start: 1.4,
            sample_rate: 48_000,
            channels: 1,
        };
        assert_eq!(lead(&ahead(2048.0)).map(|skip| skip.samples), Some(2048));
        assert_eq!(lead(&ahead(2049.0)), None);
        // Under half a sample rounds to nothing to skip.
        assert_eq!(lead(&ahead(0.4)), None);
    }

    #[test]
    fn counts_frames_that_are_zero_on_every_channel() {
        let data = pcm(&[[0.0, 0.0], [-0.0, 0.0], [0.0, 1e-9], [0.0, 0.0]]);
        assert_eq!(leading_silent_frames(&data, 2), (2, 4));
        assert_eq!(leading_silent_frames(&pcm(&[[0.0, 0.0]; 3]), 2), (3, 3));
        assert_eq!(leading_silent_frames(&[], 1), (0, 0));
        // A trailing partial frame is not a frame.
        assert_eq!(leading_silent_frames(&[0u8; 10], 1), (2, 2));
    }

    #[test]
    fn needs_exactly_one_picture_and_one_sound_with_start_times() {
        let probe = json!({"streams": [
            {"codec_type": "video", "start_time": "1.466667"},
            {"codec_type": "audio", "start_time": "1.443444",
             "sample_rate": "44100", "channels": 2},
        ]});
        assert_eq!(stream_layout(&probe), Some(encoded_derivative()));

        for broken in [
            json!({"streams": [{"codec_type": "audio", "start_time": "0.0",
                "sample_rate": "44100", "channels": 1}]}),
            json!({"streams": [{"codec_type": "video", "start_time": "0.0"},
                {"codec_type": "audio", "start_time": "N/A",
                 "sample_rate": "44100", "channels": 1}]}),
            json!({"streams": [{"codec_type": "video", "start_time": "0.0"},
                {"codec_type": "audio", "start_time": "0.0",
                 "sample_rate": "0", "channels": 1}]}),
            json!({"streams": [{"codec_type": "video", "start_time": "0.0"},
                {"codec_type": "audio", "start_time": "0.0",
                 "sample_rate": "44100", "channels": 0}]}),
            json!({"streams": [{"codec_type": "video", "start_time": "0.0"},
                {"codec_type": "audio", "start_time": "0.0",
                 "sample_rate": "44100", "channels": 1},
                {"codec_type": "audio", "start_time": "0.0",
                 "sample_rate": "44100", "channels": 1}]}),
            json!({}),
        ] {
            assert_eq!(stream_layout(&broken), None, "{broken}");
        }
    }
}
