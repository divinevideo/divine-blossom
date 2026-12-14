//! Validate the two single-file HLS renditions before publishing a square master.
use anyhow::{bail, ensure, Context, Result};
use std::{collections::HashSet, fs, io::Write, path::Path};

const PACKET_BYTES: u64 = 188;
const MAX_NULL_PACKETS: u64 = 16;

pub(crate) fn prepare(input: &Path, output: &Path) -> Result<()> {
    let master = rewrite_master(&fs::read_to_string(input.join("master.m3u8"))?)?;
    let mut variants = Vec::new();
    for side in [720, 480] {
        let child = format!("stream_{side}p.m3u8");
        let ts = format!("stream_{side}p.ts");
        let cached = fs::read_to_string(input.join(&child))?;
        let generated = fs::read_to_string(output.join(&child))?;
        let old_length = fs::metadata(input.join(&ts))?.len();
        let new_length = fs::metadata(output.join(&ts))?.len();
        let old_duration = validate_child(&cached, &ts, old_length)
            .with_context(|| format!("invalid input {child}"))?;
        let new_duration = validate_child(&generated, &ts, new_length)
            .with_context(|| format!("invalid output {child}"))?;
        ensure!(
            (old_duration - new_duration).abs() <= 0.001,
            "{child} duration changed"
        );
        let padding = old_length
            .checked_sub(new_length)
            .context("remux exceeds cached byte range")?;
        ensure!(
            padding / PACKET_BYTES <= MAX_NULL_PACKETS,
            "{ts} needs excessive padding"
        );
        variants.push((ts, padding / PACKET_BYTES, child, cached));
    }

    // Previously cached child playlists must address exactly the same byte range.
    // MPEG-TS null packets carry no media or timing information (PID 0x1fff).
    let mut null_packet = [0xff; PACKET_BYTES as usize];
    null_packet[..4].copy_from_slice(&[0x47, 0x1f, 0xff, 0x10]);
    for (ts, packets, child, cached) in variants {
        if packets > 0 {
            let mut file = fs::OpenOptions::new().append(true).open(output.join(ts))?;
            for _ in 0..packets {
                file.write_all(&null_packet)?;
            }
        }
        fs::write(output.join(child), cached)?;
    }
    fs::write(output.join("master.m3u8"), master)?;
    Ok(())
}

// Parse quoted values as a whole: CODECS and other HLS attributes can contain commas.
fn attributes(mut text: &str) -> Result<Vec<(&str, &str)>> {
    let mut attrs = Vec::new();
    loop {
        let (name, rest) = text.split_once('=').context("missing attribute value")?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'),
            "invalid attribute name"
        );
        ensure!(
            !attrs.iter().any(|(seen, _)| *seen == name),
            "duplicate {name}"
        );
        let end = match rest.strip_prefix('"') {
            Some(quoted) => 2 + quoted.find('"').context("unterminated quoted value")?,
            None => rest.find(',').unwrap_or(rest.len()),
        };
        let (value, remaining) = rest.split_at(end);
        ensure!(!value.is_empty(), "empty attribute {name}");
        attrs.push((name, value));
        if remaining.is_empty() {
            return Ok(attrs);
        }
        text = remaining
            .strip_prefix(',')
            .context("invalid attribute separator")?;
    }
}

fn rewrite_master(master: &str) -> Result<String> {
    let mut lines = master.lines();
    ensure!(lines.next() == Some("#EXTM3U"), "invalid master header");
    let mut result = vec!["#EXTM3U".to_owned()];
    let mut seen = HashSet::new();
    while let Some(line) = lines.next() {
        if let Some(text) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            let uri = lines.next().context("missing variant playlist")?;
            let square = match uri {
                "stream_720p.m3u8" => "720x720",
                "stream_480p.m3u8" => "480x480",
                _ => bail!("unexpected variant URI"),
            };
            ensure!(seen.insert(uri), "duplicate variant {uri}");
            let mut attrs = attributes(text)?;
            ensure!(
                attrs
                    .iter()
                    .any(|(k, v)| *k == "BANDWIDTH" && v.parse::<u64>().is_ok_and(|n| n > 0)),
                "missing or invalid bandwidth"
            );
            ensure!(
                !attrs.iter().any(|(k, _)| k.ends_with("URI")),
                "external variant reference"
            );
            let (_, resolution) = attrs
                .iter_mut()
                .find(|(k, _)| *k == "RESOLUTION")
                .context("missing variant resolution")?;
            ensure!(
                resolution.split_once('x').is_some_and(|(w, h)| [w, h]
                    .iter()
                    .all(|s| s.parse::<u32>().is_ok_and(|v| v > 0))),
                "invalid variant resolution"
            );
            *resolution = square;
            let rewritten = attrs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",");
            result.push(format!("#EXT-X-STREAM-INF:{rewritten}"));
            result.push(uri.to_owned());
        } else {
            match line.split_once(':') {
                Some(("#EXT-X-VERSION", version)) => {
                    ensure!(version.parse::<u32>()? > 0, "invalid version")
                }
                Some(("#EXT-X-SESSION-DATA" | "#EXT-X-START", value)) => {
                    ensure!(
                        !attributes(value)?.iter().any(|(k, _)| k.ends_with("URI")),
                        "external master reference"
                    );
                }
                _ if line == "#EXT-X-INDEPENDENT-SEGMENTS" || ignorable(line) => {}
                _ => bail!("unsupported master layout"),
            }
            result.push(line.to_owned());
        }
    }
    ensure!(seen.len() == 2, "missing variant playlist");
    result.push(String::new());
    Ok(result.join("\n"))
}

fn ignorable(line: &str) -> bool {
    line.is_empty() || (line.starts_with('#') && !line.starts_with("#EXT"))
}

// Support the FFmpeg VOD layout where one byte range covers the entire TS.
fn validate_child(playlist: &str, ts: &str, file_size: u64) -> Result<f64> {
    let mut lines = playlist.lines();
    ensure!(
        lines.next() == Some("#EXTM3U"),
        "invalid media playlist header"
    );
    let mut lines = lines.filter(|s| !ignorable(s));
    let mut tags = HashSet::new();
    let mut target = 0u64;
    let duration: f64 = loop {
        let line = lines.next().context("missing segment")?;
        let (tag, value) = line.split_once(':').unwrap_or((line, ""));
        ensure!(tags.insert(tag), "duplicate media tag {tag}");
        match tag {
            "#EXT-X-VERSION" => ensure!(
                value.parse::<u64>()? >= 4,
                "invalid byte-range playlist version"
            ),
            "#EXT-X-PLAYLIST-TYPE" => ensure!(value == "VOD", "expected VOD"),
            "#EXT-X-TARGETDURATION" => target = value.parse()?,
            "#EXT-X-MEDIA-SEQUENCE" => ensure!(value == "0", "unexpected initial media sequence"),
            "#EXT-X-INDEPENDENT-SEGMENTS" if value.is_empty() => (),
            "#EXTINF" => break value.split_once(',').context("invalid EXTINF")?.0.parse()?,
            _ => bail!("unsupported media playlist layout"),
        }
    };
    ensure!(
        tags.contains("#EXT-X-VERSION") && tags.contains("#EXT-X-PLAYLIST-TYPE"),
        "missing VOD or version tag"
    );
    // FFmpeg's hlsenc computes TARGETDURATION with lrint() on an accumulated
    // double, so an exact .500000 EXTINF value can carry the lower integer
    // target while staying within RFC 8216 §4.3.3.1's +0.5 rounding boundary.
    ensure!(
        target > 0 && duration.is_finite() && duration > 0.0 && duration <= target as f64 + 0.5,
        "invalid segment duration"
    );
    ensure!(
        file_size > 0 && file_size % PACKET_BYTES == 0,
        "invalid TS file size"
    );
    let range = format!("#EXT-X-BYTERANGE:{file_size}@0");
    ensure!(
        lines.next() == Some(range.as_str()),
        "expected one whole-file byte range"
    );
    ensure!(lines.next() == Some(ts), "unexpected segment URI");
    ensure!(
        lines.next() == Some("#EXT-X-ENDLIST") && lines.next().is_none(),
        "expected a single complete segment"
    );
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::{tempdir, TempDir};

    const MASTER: &str = "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXT-X-STREAM-INF:BANDWIDTH=1300000,CODECS=\"avc1.4d401f,mp4a.40.2\",RESOLUTION=854x480,STABLE-VARIANT-ID=\"low\"\nstream_480p.m3u8\n\n#EXT-X-STREAM-INF:RESOLUTION=1280x720,BANDWIDTH=2400000\nstream_720p.m3u8\n";

    fn child(side: u32) -> String {
        format!("#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXTINF:6.400000,\n#EXT-X-BYTERANGE:376@0\nstream_{side}p.ts\n#EXT-X-ENDLIST\n")
    }

    fn family() -> (TempDir, TempDir) {
        let input = tempdir().unwrap();
        let output = tempdir().unwrap();
        fs::write(input.path().join("master.m3u8"), MASTER).unwrap();
        for dir in [&input, &output] {
            for side in [720, 480] {
                fs::write(dir.path().join(format!("stream_{side}p.ts")), [0; 376]).unwrap();
                fs::write(dir.path().join(format!("stream_{side}p.m3u8")), child(side)).unwrap();
            }
        }
        (input, output)
    }

    #[test]
    fn changes_only_resolution_for_the_two_existing_variants() {
        let (input, output) = family();
        prepare(input.path(), output.path()).unwrap();
        assert_eq!(
            fs::read_to_string(output.path().join("master.m3u8")).unwrap(),
            MASTER
                .replace("854x480", "480x480")
                .replace("1280x720", "720x720")
        );
    }

    #[test]
    fn pads_shorter_ts_with_a_null_packet_and_restores_cached_playlist_bytes() {
        let (input, output) = family();
        let ts = output.path().join("stream_720p.ts");
        let playlist = output.path().join("stream_720p.m3u8");
        fs::write(&ts, [7; 188]).unwrap();
        fs::write(
            &playlist,
            child(720)
                .replace("376@0", "188@0")
                .replace("6.400000", "6.400001"),
        )
        .unwrap();
        prepare(input.path(), output.path()).unwrap();
        let bytes = fs::read(ts).unwrap();
        assert_eq!(&bytes[..188], &[7; 188]);
        assert_eq!(&bytes[188..192], &[0x47, 0x1f, 0xff, 0x10]);
        assert_eq!(&bytes[192..], &[0xff; 184]);
        assert_eq!(fs::read_to_string(playlist).unwrap(), child(720));
    }

    #[test]
    fn refuses_external_uris_and_unsupported_variant_layouts() {
        let (input, output) = family();
        for invalid in [
            MASTER.replace(
                "stream_480p.m3u8",
                "https://example.invalid/stream_480p.m3u8",
            ),
            MASTER.replace("stream_480p.m3u8", "stream_720p.m3u8"),
            MASTER.replace("stream_480p.m3u8", "stream_1080p.m3u8"),
            MASTER.replace(
                "#EXT-X-INDEPENDENT-SEGMENTS",
                "#EXT-X-MEDIA:TYPE=AUDIO,URI=\"other.m3u8\"",
            ),
            MASTER.replace("RESOLUTION=1280x720,", ""),
        ] {
            fs::write(input.path().join("master.m3u8"), invalid).unwrap();
            assert!(prepare(input.path(), output.path()).is_err());
            assert!(!output.path().join("master.m3u8").exists());
        }
    }

    #[test]
    fn accepts_half_second_target_duration_boundary_and_rejects_overruns() {
        for (target, duration) in [(5, "5.500000"), (6, "6.500000"), (7, "6.533333")] {
            let (input, output) = family();
            for side in [720, 480] {
                let playlist = child(side)
                    .replace(
                        "#EXT-X-TARGETDURATION:6",
                        &format!("#EXT-X-TARGETDURATION:{target}"),
                    )
                    .replace("#EXTINF:6.400000,", &format!("#EXTINF:{duration},"));
                for dir in [&input, &output] {
                    fs::write(dir.path().join(format!("stream_{side}p.m3u8")), &playlist).unwrap();
                }
            }
            prepare(input.path(), output.path()).unwrap();
        }

        for (target, duration) in [
            (5, "5.500001"),
            (6, "6.500001"),
            (6, "6.533333"),
            (6, "6.600000"),
            (6, "7.000000"),
            (0, "0.400000"),
        ] {
            let (input, output) = family();
            let playlist = child(720)
                .replace(
                    "#EXT-X-TARGETDURATION:6",
                    &format!("#EXT-X-TARGETDURATION:{target}"),
                )
                .replace("#EXTINF:6.400000,", &format!("#EXTINF:{duration},"));
            for dir in [&input, &output] {
                fs::write(dir.path().join("stream_720p.m3u8"), &playlist).unwrap();
            }
            assert!(prepare(input.path(), output.path()).is_err());
            assert!(!output.path().join("master.m3u8").exists());
        }
    }

    #[test]
    fn requires_one_compatible_whole_file_range_per_variant() {
        let (input, output) = family();
        let name = "stream_480p.m3u8";
        let valid = child(480);
        for dir in [&input, &output] {
            for invalid in [
                valid.replace("376@0", "375@0"),
                valid.replace("376@0", "376@1"),
                valid.replace("6.400000", "6.420000"),
                valid.replace("stream_480p.ts", "../stream_480p.ts"),
                valid.replace("#EXTINF:", "#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:"),
                valid.replace(
                    "#EXT-X-ENDLIST",
                    "#EXTINF:0.3,\n#EXT-X-BYTERANGE:188@376\nstream_480p.ts\n#EXT-X-ENDLIST",
                ),
            ] {
                fs::write(dir.path().join(name), invalid).unwrap();
                assert!(prepare(input.path(), output.path()).is_err());
                assert!(!output.path().join("master.m3u8").exists());
            }
            fs::write(dir.path().join(name), &valid).unwrap();
        }

        // A valid longer remux would overrun the cached range.
        fs::write(output.path().join("stream_480p.ts"), [0; 564]).unwrap();
        fs::write(output.path().join(name), valid.replace("376@0", "564@0")).unwrap();
        assert!(prepare(input.path(), output.path()).is_err());

        // Both ranges are well-formed, but a 17-packet difference exceeds the limit.
        fs::write(input.path().join("stream_480p.ts"), [0; 3760]).unwrap();
        fs::write(input.path().join(name), valid.replace("376@0", "3760@0")).unwrap();
        assert!(prepare(input.path(), output.path()).is_err());
    }
}
