//! 纯 Rust Android sdat2img + 流式 Brotli 无损稀疏镜像还原引擎。
//!
//! 支持 Transfer List v1 / v2 / v3 / v4 的 `new` / `zero` / `erase` 指令，
//! 内置纯 Rust `brotli::Decompressor` 流式解压 `.new.dat.br`（零外部工具依赖），
//! 原子写临时文件并校验完整大小与 ext4 超级块魔数（`0xEF53` @ `0x438`）。

use crate::error::{AppError, AppResult};
use brotli::Decompressor;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const BLOCK_SIZE: u64 = 4096;
#[allow(dead_code)]
pub const EXT4_MAGIC_OFFSET: u64 = 0x438;
pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EROFS_MAGIC_OFFSET: u64 = 0x400;
pub const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const CHUNK_BLOCKS: u64 = 256; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferOp {
    New,
    Zero,
    Erase,
}

#[derive(Debug, Clone)]
pub struct TransferCommand {
    pub op: TransferOp,
    pub ranges: Vec<(u64, u64)>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TransferList {
    pub version: u32,
    pub header_blocks: u64,
    pub stash_entries: u64,
    pub stash_blocks: u64,
    pub commands: Vec<TransferCommand>,
    pub new_blocks: u64,
    pub zero_blocks: u64,
    pub erase_blocks: u64,
    pub image_blocks: u64,
}

impl TransferList {
    pub fn expected_new_bytes(&self) -> u64 {
        self.new_blocks * BLOCK_SIZE
    }

    pub fn image_bytes(&self) -> u64 {
        self.image_blocks * BLOCK_SIZE
    }

    pub fn total_work_blocks(&self) -> u64 {
        self.new_blocks + self.zero_blocks + self.erase_blocks
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconstructResult {
    pub image_path: String,
    pub image_size: u64,
    pub image_blocks: u64,
    pub version: u32,
    pub new_blocks: u64,
    pub zero_blocks: u64,
    pub erase_blocks: u64,
    pub uncompressed_new_bytes: u64,
    pub ext4_magic: Option<u16>,
}

fn parse_u64_field(token: &str, field: &str) -> AppResult<u64> {
    let t = token.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::Sdat2Img(format!(
            "transfer.list 的 {field} 不是非负整数：{token:?}"
        )));
    }
    t.parse::<u64>()
        .map_err(|_| AppError::Sdat2Img(format!("transfer.list 的 {field} 溢出：{token:?}")))
}

pub fn parse_transfer_list(content: &str) -> AppResult<TransferList> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 2 {
        return Err(AppError::Sdat2Img("transfer.list 缺少版本或块计数".into()));
    }

    let version = parse_u64_field(lines[0], "版本号")? as u32;
    if !(1..=4).contains(&version) {
        return Err(AppError::Sdat2Img(format!(
            "不支持的 transfer.list 版本：{version}（仅支持 v1-v4）"
        )));
    }
    let header_blocks = parse_u64_field(lines[1], "块计数")?;
    let (stash_entries, stash_blocks, cmd_start) = if version >= 2 {
        if lines.len() < 4 {
            return Err(AppError::Sdat2Img(
                "transfer.list v2-v4 缺少 stash 头信息".into(),
            ));
        }
        (
            parse_u64_field(lines[2], "stash 条目数")?,
            parse_u64_field(lines[3], "stash 块数")?,
            4usize,
        )
    } else {
        (0, 0, 2usize)
    };

    let mut commands = Vec::new();
    let mut new_blocks = 0u64;
    let mut zero_blocks = 0u64;
    let mut erase_blocks = 0u64;
    let mut image_blocks = 0u64;

    for (offset, raw) in lines[cmd_start..].iter().enumerate() {
        let line_no = cmd_start + offset + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut split = line.splitn(2, char::is_whitespace);
        let op_str = split.next().unwrap_or("");
        let rest = split.next().unwrap_or("").trim();
        if rest.is_empty() {
            return Err(AppError::Sdat2Img(format!(
                "transfer.list 第 {line_no} 行缺少范围参数：{line:?}"
            )));
        }
        let op = match op_str {
            "new" => TransferOp::New,
            "zero" => TransferOp::Zero,
            "erase" => TransferOp::Erase,
            other => {
                return Err(AppError::Sdat2Img(format!(
                    "transfer.list 第 {line_no} 行包含未知指令：{other:?}"
                )));
            }
        };

        let compact: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
        let nums: Vec<u64> = compact
            .split(',')
            .map(|tok| {
                tok.parse::<u64>().map_err(|_| {
                    AppError::Sdat2Img(format!("transfer.list 第 {line_no} 行范围不是整数：{line:?}"))
                })
            })
            .collect::<AppResult<_>>()?;

        if nums.is_empty() {
            return Err(AppError::Sdat2Img(format!(
                "transfer.list 第 {line_no} 行范围为空"
            )));
        }
        let count = nums[0] as usize;
        let values = &nums[1..];
        if count == 0 || count != values.len() || count % 2 != 0 {
            return Err(AppError::Sdat2Img(format!(
                "transfer.list 第 {line_no} 行范围计数不合法：声明 {count} 个，实际 {} 个",
                values.len()
            )));
        }

        let mut ranges = Vec::with_capacity(count / 2);
        for pair in values.chunks_exact(2) {
            let (start, end) = (pair[0], pair[1]);
            if end <= start {
                return Err(AppError::Sdat2Img(format!(
                    "transfer.list 第 {line_no} 行范围非法：[{start}, {end})"
                )));
            }
            let span = end - start;
            match op {
                TransferOp::New => new_blocks += span,
                TransferOp::Zero => zero_blocks += span,
                TransferOp::Erase => erase_blocks += span,
            }
            if end > image_blocks {
                image_blocks = end;
            }
            ranges.push((start, end));
        }

        commands.push(TransferCommand { op, ranges });
    }

    if commands.is_empty() {
        return Err(AppError::Sdat2Img(
            "transfer.list 不包含任何 new / zero / erase 指令".into(),
        ));
    }

    if header_blocks != new_blocks + zero_blocks {
        return Err(AppError::Sdat2Img(format!(
            "transfer.list 头部块计数与指令不一致：头部 {header_blocks} 块，new+zero 实际 {} 块",
            new_blocks + zero_blocks
        )));
    }

    Ok(TransferList {
        version,
        header_blocks,
        stash_entries,
        stash_blocks,
        commands,
        new_blocks,
        zero_blocks,
        erase_blocks,
        image_blocks,
    })
}

/// 校验动态分区镜像的文件系统超级块魔数：支持 ext4 (`0xEF53` @ `0x438`) 与 EROFS (`0xE0F5E1E2` @ `0x400`，Flyme 10+ 使用)。
pub fn verify_ext4_magic(path: &Path) -> AppResult<u16> {
    let mut file = File::open(path).map_err(|e| {
        AppError::Ext4Magic(format!("无法读取镜像 {}：{e}", path.display()))
    })?;
    file.seek(SeekFrom::Start(EROFS_MAGIC_OFFSET))
        .map_err(|e| AppError::Ext4Magic(format!("镜像过小无法定位 0x400：{e}")))?;
    let mut header = [0u8; 0x3A]; // 0x400 .. 0x43A
    file.read_exact(&mut header).map_err(|_| {
        AppError::Ext4Magic(format!("镜像长度不足，无法读取文件系统魔数：{}", path.display()))
    })?;
    let ext4_magic = u16::from_le_bytes([header[0x38], header[0x39]]);
    if ext4_magic == EXT4_MAGIC {
        return Ok(EXT4_MAGIC);
    }
    let erofs_magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    if erofs_magic == EROFS_MAGIC {
        return Ok(0xE0F5);
    }
    Err(AppError::Ext4Magic(format!(
        "{} 文件系统魔数异常（ext4@0x438=0x{ext4_magic:04X}，erofs@0x400=0x{erofs_magic:08X}，期望 ext4 0xEF53 或 EROFS 0xE0F5E1E2）",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("image")
    )))
}

pub fn has_ext4_magic(path: &Path) -> bool {
    verify_ext4_magic(path).is_ok()
}

/// 从顺序 `new.dat` 或 `new.dat.br` 数据流还原原始镜像。
pub fn reconstruct_image<R, F>(
    parsed: &TransferList,
    source: R,
    output_path: &Path,
    compressed: bool,
    check_ext4: bool,
    overwrite: bool,
    mut on_progress: F,
) -> AppResult<ReconstructResult>
where
    R: Read,
    F: FnMut(f64, String),
{
    if output_path.exists() {
        if output_path.is_dir() {
            return Err(AppError::Sdat2Img(format!(
                "输出路径是目录：{}",
                output_path.display()
            )));
        }
        if !overwrite {
            return Err(AppError::Sdat2Img(format!(
                "输出文件已存在，拒绝覆盖：{}",
                output_path.display()
            )));
        }
    }

    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("partition.img");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));

    let result = (|| -> AppResult<ReconstructResult> {
        let out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        out_file.set_len(parsed.image_bytes())?;
        let mut out = BufWriter::with_capacity(1024 * 1024, out_file);

        let mut reader: Box<dyn Read> = if compressed {
            Box::new(Decompressor::new(BufReader::with_capacity(256 * 1024, source), 128 * 1024))
        } else {
            Box::new(BufReader::with_capacity(1024 * 1024, source))
        };

        let expected_new = parsed.expected_new_bytes();
        let total_units = parsed.total_work_blocks().max(1);
        let mut done_units = 0u64;
        let mut bytes_read = 0u64;
        let mut last_reported = -1.0f64;

        let mut buf = vec![0u8; (CHUNK_BLOCKS * BLOCK_SIZE) as usize];
        let zero_buf = vec![0u8; (CHUNK_BLOCKS * BLOCK_SIZE) as usize];

        on_progress(0.0, format!("开始还原 {file_name}…"));

        for cmd in &parsed.commands {
            match cmd.op {
                TransferOp::New => {
                    for &(start_block, end_block) in &cmd.ranges {
                        out.seek(SeekFrom::Start(start_block * BLOCK_SIZE))?;
                        let mut remaining = end_block - start_block;
                        while remaining > 0 {
                            let take = remaining.min(CHUNK_BLOCKS);
                            let byte_len = (take * BLOCK_SIZE) as usize;
                            read_exact_counting(&mut reader, &mut buf[..byte_len], &mut bytes_read, expected_new)?;
                            out.write_all(&buf[..byte_len])?;
                            remaining -= take;
                            done_units += take;
                            let frac = (done_units as f64 / total_units as f64).min(1.0);
                            if frac - last_reported >= 0.01 {
                                last_reported = frac;
                                on_progress(
                                    frac,
                                    format!(
                                        "还原 {file_name}：{:.1}%（{done_units}/{total_units} 块）",
                                        frac * 100.0
                                    ),
                                );
                            }
                        }
                    }
                }
                TransferOp::Zero | TransferOp::Erase => {
                    for &(start_block, end_block) in &cmd.ranges {
                        out.seek(SeekFrom::Start(start_block * BLOCK_SIZE))?;
                        let mut remaining = end_block - start_block;
                        while remaining > 0 {
                            let take = remaining.min(CHUNK_BLOCKS);
                            let byte_len = (take * BLOCK_SIZE) as usize;
                            out.write_all(&zero_buf[..byte_len])?;
                            remaining -= take;
                            done_units += take;
                        }
                    }
                }
            }
        }

        // 确认没有多余未消费数据
        let mut extra = [0u8; 1];
        if reader.read(&mut extra)? > 0 {
            return Err(AppError::Sdat2Img(format!(
                "new.dat 数据超出 transfer.list 声明：期望 {expected_new} 字节，仍有额外数据"
            )));
        }

        out.flush()?;
        out.get_ref().sync_all()?;
        drop(out);

        let actual_size = fs::metadata(&tmp_path)?.len();
        if actual_size != parsed.image_bytes() {
            return Err(AppError::Sdat2Img(format!(
                "还原后的镜像大小不正确：期望 {} 字节，实际 {actual_size} 字节",
                parsed.image_bytes()
            )));
        }

        let magic = if check_ext4 {
            Some(verify_ext4_magic(&tmp_path)?)
        } else {
            None
        };

        fs::rename(&tmp_path, output_path)?;
        on_progress(1.0, format!("{file_name} 还原完成并校验通过"));

        Ok(ReconstructResult {
            image_path: output_path.display().to_string(),
            image_size: actual_size,
            image_blocks: parsed.image_blocks,
            version: parsed.version,
            new_blocks: parsed.new_blocks,
            zero_blocks: parsed.zero_blocks,
            erase_blocks: parsed.erase_blocks,
            uncompressed_new_bytes: bytes_read,
            ext4_magic: magic,
        })
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn read_exact_counting<R: Read>(
    reader: &mut R,
    mut buf: &mut [u8],
    bytes_read: &mut u64,
    expected: u64,
) -> AppResult<()> {
    while !buf.is_empty() {
        let n = reader.read(buf)?;
        if n == 0 {
            return Err(AppError::Sdat2Img(format!(
                "new.dat 数据不足：期望 {expected} 字节，实际仅 {bytes_read} 字节"
            )));
        }
        *bytes_read += n as u64;
        if *bytes_read > expected {
            return Err(AppError::Sdat2Img(format!(
                "new.dat 数据超出 transfer.list 声明：期望 {expected} 字节"
            )));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reconstruct_brotli_and_verify_ext4_magic() {
        let tl_text = "4\n3\n0\n0\nerase 2,0,4\nnew 2,0,2\nzero 2,2,3\n";
        let tl = parse_transfer_list(tl_text).unwrap();
        assert_eq!(tl.image_blocks, 4);
        assert_eq!(tl.new_blocks, 2);
        assert_eq!(tl.zero_blocks, 1);

        let mut raw_new = vec![0u8; (2 * BLOCK_SIZE) as usize];
        raw_new[EXT4_MAGIC_OFFSET as usize..EXT4_MAGIC_OFFSET as usize + 2]
            .copy_from_slice(&EXT4_MAGIC.to_le_bytes());

        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 4, 20);
            writer.write_all(&raw_new).unwrap();
        }

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("system.img");
        let res = reconstruct_image(
            &tl,
            Cursor::new(compressed),
            &out,
            true,
            true,
            true,
            |_, _| {},
        )
        .unwrap();

        assert_eq!(res.image_size, 4 * BLOCK_SIZE);
        assert_eq!(res.ext4_magic, Some(EXT4_MAGIC));
        assert!(has_ext4_magic(&out));
    }

    #[test]
    fn accepts_erofs_magic_for_flyme10_images() {
        let tl = parse_transfer_list("4\n1\n0\n0\nnew 2,0,1\n").unwrap();
        let mut raw = vec![0u8; BLOCK_SIZE as usize];
        raw[EROFS_MAGIC_OFFSET as usize..EROFS_MAGIC_OFFSET as usize + 4]
            .copy_from_slice(&EROFS_MAGIC.to_le_bytes());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("system_ext.img");
        let res = reconstruct_image(&tl, Cursor::new(raw), &out, false, true, true, |_, _| {}).unwrap();
        assert_eq!(res.ext4_magic, Some(0xE0F5));
        assert!(has_ext4_magic(&out));
    }

    #[test]
    fn rejects_invalid_ext4_magic() {
        let tl = parse_transfer_list("4\n1\n0\n0\nnew 2,0,1\n").unwrap();
        let raw = vec![0u8; BLOCK_SIZE as usize];
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("bad.img");
        let err = reconstruct_image(&tl, Cursor::new(raw), &out, false, true, true, |_, _| {});
        assert!(matches!(err, Err(AppError::Ext4Magic(_))));
        assert!(!out.exists());
    }
}
