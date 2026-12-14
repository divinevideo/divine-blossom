// ABOUTME: Correct the container and H.264 display aspect of the two legacy
// ABOUTME: square-video renditions, verifying each playback object independently.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{path::Path, time::Duration};
use tokio::process::Command;

#[derive(Clone, Copy)]
enum Geometry {
    Source,
    Legacy(u32),
    Repaired(u32),
}

impl Geometry {
    fn accepts(self, v: &Value) -> bool {
        let (Some(w), Some(h)) = (v["width"].as_u64(), v["height"].as_u64()) else {
            return false;
        };
        let legacy_sar = matches!(
            v["sample_aspect_ratio"].as_str(),
            None | Some("0:1" | "1:1" | "N/A")
        );
        let dar = v["display_aspect_ratio"].as_str();
        match self {
            Self::Source => w > 0 && w == h && legacy_sar && matches!(dar, None | Some("1:1")),
            Self::Legacy(side) | Self::Repaired(side) => {
                let (width, sar, legacy_dar) = match side {
                    720 => (1280, "9:16", "16:9"),
                    480 => (854, "240:427", "427:240"),
                    _ => return false,
                };
                w == width
                    && h == u64::from(side)
                    && match self {
                        Self::Legacy(_) => legacy_sar && dar.is_none_or(|r| r == legacy_dar),
                        // Decoded frames report SAR, while the stream also reports DAR.
                        _ => v["sample_aspect_ratio"] == sar && dar.is_none_or(|r| r == "1:1"),
                    }
            }
        }
    }
}

fn unrotated(v: &Value) -> bool {
    v["tags"]["rotate"].as_str().is_none_or(|r| r == "0")
        && v["side_data_list"].as_array().is_none_or(|items| {
            items
                .iter()
                .all(|s| s["side_data_type"] != "Display Matrix" && s["rotation"].is_null())
        })
}

fn validate_layout(probe: &Value, expected: Geometry) -> Result<&Value> {
    let streams = probe["streams"].as_array().context("Missing streams")?;
    let video = match (expected, streams.as_slice()) {
        (_, [video]) => video,
        (_, [video, audio])
            if video["codec_type"] == "video"
                && audio["codec_type"] == "audio"
                && audio["codec_name"] == "aac" =>
        {
            video
        }
        (Geometry::Source, [audio, video])
            if audio["codec_type"] == "audio"
                && audio["codec_name"] == "aac"
                && video["codec_type"] == "video" =>
        {
            video
        }
        _ => anyhow::bail!("Expected one video track and at most one AAC track"),
    };
    ensure!(
        video["codec_type"] == "video"
            && video["codec_name"] == "h264"
            && video["pix_fmt"] == "yuv420p"
            && video["disposition"]["attached_pic"] != 1
            && unrotated(video)
            && expected.accepts(video),
        "Unexpected H.264 geometry or layout"
    );
    if matches!(expected, Geometry::Repaired(_)) {
        ensure!(
            video["display_aspect_ratio"] == "1:1",
            "Missing corrected display aspect"
        );
    }
    Ok(video)
}

fn video_stream(probe: &Value) -> Result<&Value> {
    probe["streams"]
        .as_array()
        .and_then(|streams| streams.iter().find(|s| s["codec_type"] == "video"))
        .context("Missing video stream")
}

// Set the demuxer explicitly, including for the extensionless original.
fn media_input<'a>(cmd: &'a mut Command, path: &Path, ts: bool) -> &'a mut Command {
    cmd.args([
        "-protocol_whitelist",
        "file",
        "-f",
        if ts { "mpegts" } else { "mov" },
        "-i",
    ])
    .arg(path)
}

async fn run(cmd: &mut Command, action: &str) -> Result<Vec<u8>> {
    let result = crate::media_command::output(cmd, Duration::from_secs(120))
        .await
        .with_context(|| action.to_owned())?;
    ensure!(
        result.status.success() && result.stderr.is_empty(),
        "{action} failed"
    );
    Ok(result.stdout)
}

async fn inspect(path: &Path, ts: bool, expected: Geometry) -> Result<Value> {
    // Bound the inspection output. Hitting the packet limit rejects the whole
    // input; a successful result always describes all frames through EOF.
    let mut cmd = Command::new("ffprobe");
    let entries = concat!(
            "stream=codec_type,codec_name,pix_fmt,width,height,sample_aspect_ratio,display_aspect_ratio,",
            "nb_read_packets,time_base,duration,profile,level,color_primaries,color_transfer,color_space,",
            "color_range,chroma_location,sample_rate,channel_layout,channels:",
            "stream_tags=rotate:stream_side_data=side_data_type,rotation:stream_disposition=attached_pic:",
            "frame=media_type,width,height,sample_aspect_ratio,pix_fmt,best_effort_timestamp,",
            "duration,pkt_duration,nb_samples:frame_side_data=side_data_type,rotation");
    cmd.args([
        "-v",
        "error",
        "-of",
        "json",
        "-read_intervals",
        "%+#8193",
        "-count_packets",
        "-show_entries",
        entries,
    ]);
    let bytes = run(
        media_input(&mut cmd, path, ts),
        "Inspect aspect repair media",
    )
    .await?;
    let probe: Value = serde_json::from_slice(&bytes)?;
    let video = validate_layout(&probe, expected)?;
    let streams = probe["streams"].as_array().unwrap();
    let mut packet_count = 0_u64;
    for s in streams {
        packet_count += s["nb_read_packets"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&n| n > 0)
            .context("Missing packets")? as u64;
    }
    ensure!(packet_count < 8193, "Media exceeds bounded inspection");
    let frames = probe["frames"]
        .as_array()
        .context("Missing decoded frames")?;
    let mut saw_video = false;
    let mut saw_audio = false;
    for frame in frames {
        match frame["media_type"].as_str() {
            Some("video") => {
                saw_video = true;
                ensure!(
                    expected.accepts(frame)
                        && frame["pix_fmt"] == "yuv420p"
                        && unrotated(frame)
                        && frame["width"] == video["width"]
                        && frame["height"] == video["height"],
                    "Unexpected frame geometry"
                );
            }
            Some("audio") => {
                saw_audio = true;
            }
            _ => anyhow::bail!("Unexpected decoded frame type"),
        }
    }
    ensure!(
        saw_video && saw_audio == (streams.len() == 2),
        "Missing decoded track"
    );
    Ok(probe)
}

async fn digest(path: &Path, ts: bool) -> Result<Vec<u8>> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args([
        "-v",
        "error",
        "-nostdin",
        "-xerror",
        "-err_detect",
        "explode",
    ]);
    media_input(&mut cmd, path, ts).args([
        "-map",
        "0:v:0",
        "-map",
        "0:a:0?",
        "-c:v",
        "rawvideo",
        "-c:a",
        "pcm_f32le",
        "-f",
        "streamhash",
        "-hash",
        "sha256",
        "-",
    ]);
    let bytes = run(&mut cmd, "Hash decoded video and audio").await?;
    ensure!(!bytes.is_empty(), "Missing media digest");
    Ok(bytes)
}

async fn remux(input: &Path, output: &Path, side: u32, ts: bool) -> Result<()> {
    let mut cmd = Command::new("ffmpeg");
    cmd.args(["-v", "error", "-nostdin", "-xerror", "-copyts"]);
    media_input(&mut cmd, input, ts).args([
        "-map",
        "0:v:0",
        "-map",
        "0:a:0?",
        "-c",
        "copy",
        "-aspect",
        "1:1",
        "-bsf:v",
        if side == 720 {
            "h264_metadata=sample_aspect_ratio=9/16"
        } else {
            "h264_metadata=sample_aspect_ratio=240/427"
        },
        "-avoid_negative_ts",
        "disabled",
    ]);
    if ts {
        cmd.args([
            "-f",
            "hls",
            "-hls_time",
            "86400",
            "-hls_flags",
            "single_file",
            "-hls_playlist_type",
            "vod",
            "-hls_segment_options",
            "mpegts_copyts=1",
        ])
        .arg(output.with_extension("m3u8"));
    } else {
        cmd.args(["-movflags", "+faststart"]).arg(output);
    }
    run(&mut cmd, "Stream-copy aspect repair").await?;
    Ok(())
}

fn video_duration(probe: &Value) -> Result<f64> {
    video_stream(probe)?["duration"]
        .as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .context("Missing video duration")
}

fn track_frames<'a>(probe: &'a Value, kind: &str) -> Vec<&'a Value> {
    probe["frames"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["media_type"] == kind)
        .collect()
}

fn verify_timing(before: &Value, after: &Value, ts: bool) -> Result<()> {
    let before_streams = before["streams"].as_array().unwrap();
    let after_streams = after["streams"].as_array().unwrap();
    ensure!(
        before_streams.len() == after_streams.len(),
        "Track count changed"
    );
    for (a, b) in before_streams.iter().zip(after_streams) {
        for key in [
            "codec_type",
            "codec_name",
            "profile",
            "level",
            "width",
            "height",
            "pix_fmt",
            "color_primaries",
            "color_transfer",
            "color_space",
            "color_range",
            "chroma_location",
            "sample_rate",
            "channel_layout",
            "channels",
            "time_base",
            "nb_read_packets",
        ] {
            ensure!(a[key] == b[key], "Stream {key} changed");
        }
    }
    for kind in ["audio", "video"] {
        let (a, b) = (track_frames(before, kind), track_frames(after, kind));
        ensure!(a.len() == b.len(), "Decoded {kind} frame count changed");
        for (a, b) in a.into_iter().zip(b) {
            let pts = |f: &Value| {
                f["best_effort_timestamp"]
                    .as_i64()
                    .context("Missing frame timestamp")
            };
            let duration = |f: &Value| {
                f["duration"]
                    .as_i64()
                    .or_else(|| f["pkt_duration"].as_i64())
                    .filter(|d| *d > 0)
                    .context("Missing frame duration")
            };
            // Re-packetizing AAC may round a PES timestamp one 90 kHz tick.
            let tolerance = u64::from(ts && kind == "audio");
            ensure!(
                pts(a)?.abs_diff(pts(b)?) <= tolerance
                    && duration(a)? == duration(b)?
                    && a["nb_samples"] == b["nb_samples"],
                "Decoded {kind} timing changed"
            );
        }
    }
    Ok(())
}

/// Returns the original's square display side for the object metadata.
pub(crate) async fn prepare(input: &Path, output: &Path) -> Result<u32> {
    let source = inspect(&input.join("original"), false, Geometry::Source)
        .await
        .context("Inspect square original")?;
    let source_side = u32::try_from(
        video_stream(&source)?["width"]
            .as_u64()
            .context("Missing square source side")?,
    )?;
    let source_duration = video_duration(&source)?;
    let mut originals = Vec::new();
    for side in [720, 480] {
        for (ext, ts) in [("mp4", false), ("ts", true)] {
            let name = format!("stream_{side}p.{ext}");
            let path = input.join(&name);
            let before = inspect(&path, ts, Geometry::Legacy(side))
                .await
                .with_context(|| format!("Inspect {name}"))?;
            ensure!(
                (video_duration(&before)? - source_duration).abs() <= 0.1
                    && before["streams"].as_array().unwrap().len()
                        == source["streams"].as_array().unwrap().len(),
                "Rendition does not match the original duration or track count"
            );
            remux(&path, &output.join(&name), side, ts)
                .await
                .with_context(|| format!("Remux {name}"))?;
            originals.push((name, side, ts, before));
        }
    }
    crate::aspect_playlist::prepare(input, output)?;
    for (name, side, ts, before) in originals {
        let candidate = output.join(&name);
        let after = inspect(&candidate, ts, Geometry::Repaired(side))
            .await
            .with_context(|| format!("Inspect repaired {name}"))?;
        verify_timing(&before, &after, ts).with_context(|| format!("Compare {name}"))?;
        ensure!(
            digest(&input.join(&name), ts).await? == digest(&candidate, ts).await?,
            "Decoded {name} content changed"
        );
    }
    Ok(source_side)
}

#[cfg(test)]
#[path = "aspect_media_tests.rs"]
mod tests;
