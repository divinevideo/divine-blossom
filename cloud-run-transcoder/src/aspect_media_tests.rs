use super::*;
use serde_json::json;

fn video(width: u32, height: u32) -> Value {
    json!({"codec_type":"video","codec_name":"h264","width":width,"height":height,
        "pix_fmt":"yuv420p", "duration":"1.0"})
}

#[test]
fn accepts_only_the_audited_source_and_rendition_geometry() {
    let source = video(480, 480);
    assert!(validate_layout(&json!({"streams":[source]}), Geometry::Source).is_ok());
    for (width, height, sar) in [(1280, 720, "9:16"), (854, 480, "240:427")] {
        let mut v = video(width, height);
        assert!(validate_layout(&json!({"streams":[v]}), Geometry::Legacy(height)).is_ok());
        v["sample_aspect_ratio"] = json!(sar);
        v["display_aspect_ratio"] = json!("1:1");
        assert!(validate_layout(&json!({"streams":[v]}), Geometry::Repaired(height)).is_ok());
        assert!(validate_layout(&json!({"streams":[v]}), Geometry::Legacy(height)).is_err());
    }
    for (key, value) in [
        ("width", json!(640)),
        ("codec_name", json!("hevc")),
        ("sample_aspect_ratio", json!("8:9")),
        ("tags", json!({"rotate":"90"})),
        (
            "side_data_list",
            json!([{"side_data_type":"Display Matrix","rotation":180}]),
        ),
    ] {
        let mut invalid = source.clone();
        invalid[key] = value;
        assert!(validate_layout(&json!({"streams":[invalid]}), Geometry::Source).is_err());
    }
    let aac = json!({"codec_type":"audio","codec_name":"aac"});
    assert!(validate_layout(&json!({"streams":[source, aac]}), Geometry::Source).is_ok());
    // Originals with audio at stream 0 and square video at stream 1 are valid.
    let audio_first = json!({"streams":[aac, source]});
    assert!(validate_layout(&audio_first, Geometry::Source).is_ok());
    assert_eq!(video_duration(&audio_first).unwrap(), 1.0);
    assert_eq!(video_stream(&audio_first).unwrap()["width"], 480);
    // Renditions must keep canonical video-first stream order.
    let legacy_720 = video(1280, 720);
    assert!(validate_layout(&json!({"streams":[aac, legacy_720]}), Geometry::Legacy(720)).is_err());
    assert!(validate_layout(&json!({"streams":[source,source]}), Geometry::Source).is_err());
    assert!(validate_layout(
        &json!({"streams":[source,{"codec_type":"audio","codec_name":"opus"}]}),
        Geometry::Source
    )
    .is_err());
    assert!(validate_layout(
        &json!({"streams":[{"codec_type":"audio","codec_name":"opus"}, source]}),
        Geometry::Source
    )
    .is_err());
}

#[tokio::test]
#[ignore = "requires ffmpeg and ffprobe"]
async fn repairs_both_playback_formats_and_preserves_their_timelines() {
    use std::{fs, process::Command};

    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let ffmpeg = |args: &[&str]| {
        let result = Command::new("ffmpeg")
            .current_dir(input.path())
            .args(["-v", "error", "-nostdin", "-y"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    ffmpeg(&[
        "-f",
        "lavfi",
        "-i",
        "testsrc2=s=240x240:r=10",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440",
        "-t",
        "1",
        "-c:v",
        "libx264",
        "-c:a",
        "aac",
        "-f",
        "mp4",
        "original",
    ]);
    for (width, side) in [(1280, 720), (854, 480)] {
        let name = format!("stream_{side}p");
        ffmpeg(&[
            "-f",
            "lavfi",
            "-i",
            &format!("testsrc2=s={width}x{side}:r=10"),
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440",
            "-t",
            "1",
            "-c:v",
            "libx264",
            "-c:a",
            "aac",
            "-f",
            "hls",
            "-hls_flags",
            "single_file",
            "-hls_playlist_type",
            "vod",
            &format!("{name}.m3u8"),
        ]);
        ffmpeg(&[
            "-i",
            &format!("{name}.ts"),
            "-c",
            "copy",
            &format!("{name}.mp4"),
        ]);
        // Give the input transport stream a few legal stuffing packets so the
        // test does not depend on one FFmpeg version's PES packet grouping.
        let ts = input.path().join(format!("{name}.ts"));
        let mut bytes = fs::read(&ts).unwrap();
        let old_size = bytes.len();
        let mut null = [0xff; 188];
        null[..4].copy_from_slice(&[0x47, 0x1f, 0xff, 0x10]);
        for _ in 0..3 {
            bytes.extend(null);
        }
        let playlist = input.path().join(format!("{name}.m3u8"));
        let adjusted = fs::read_to_string(&playlist)
            .unwrap()
            .replace(&format!("{old_size}@0"), &format!("{}@0", bytes.len()));
        fs::write(ts, bytes).unwrap();
        fs::write(playlist, adjusted).unwrap();
    }
    fs::write(input.path().join("master.m3u8"),"#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720\nstream_720p.m3u8\n#EXT-X-STREAM-INF:BANDWIDTH=1200000,RESOLUTION=854x480\nstream_480p.m3u8\n").unwrap();
    assert_eq!(prepare(input.path(), output.path()).await.unwrap(), 240);
    for side in [720, 480] {
        for ext in ["mp4", "ts"] {
            let name = format!("stream_{side}p.{ext}");
            let result = Command::new("ffprobe")
                .args([
                    "-v",
                    "error",
                    "-select_streams",
                    "v:0",
                    "-show_entries",
                    "stream=display_aspect_ratio",
                    "-of",
                    "csv=p=0",
                ])
                .arg(output.path().join(name))
                .output()
                .unwrap();
            assert!(result.status.success());
            assert!(String::from_utf8(result.stdout)
                .unwrap()
                .lines()
                .any(|s| s == "1:1"));
        }
    }

    // Re-test with an audio-first original (stream 0 = AAC, stream 1 = H.264).
    ffmpeg(&[
        "-i",
        "original",
        "-map",
        "0:a:0",
        "-map",
        "0:v:0",
        "-c",
        "copy",
        "-f",
        "mp4",
        "original_audio_first",
    ]);
    fs::rename(
        input.path().join("original_audio_first"),
        input.path().join("original"),
    )
    .unwrap();
    let output_audio_first = tempfile::tempdir().unwrap();
    assert_eq!(
        prepare(input.path(), output_audio_first.path())
            .await
            .unwrap(),
        240
    );
}

#[test]
fn only_transport_audio_may_round_by_a_single_timestamp_tick() {
    let before = json!({
        "streams": [{"time_base":"1/90000"}, {"time_base":"1/90000"}],
        "frames": [
            {"media_type":"video","best_effort_timestamp":90000,"duration":3000},
            {"media_type":"audio","best_effort_timestamp":89000,"duration":2089,"nb_samples":1024}
        ]
    });
    let mut after = before.clone();
    after["frames"][1]["best_effort_timestamp"] = json!(89001);
    verify_timing(&before, &after, true).unwrap();
    assert!(verify_timing(&before, &after, false).is_err());
    after["frames"][1]["best_effort_timestamp"] = json!(89002);
    assert!(verify_timing(&before, &after, true).is_err());
    let mut after = before.clone();
    after["frames"][0]["duration"] = json!(3001);
    assert!(verify_timing(&before, &after, true).is_err());
}
