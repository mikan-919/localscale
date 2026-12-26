#![forbid(unsafe_code)]

use crate::index::crc32_ieee;
use crate::json::JsonValue;
use std::collections::HashMap;
use std::fmt::Write as _;

// ---------------------------------------------------------------------------
// 1. `.bvocab` Binary Vocabulary Codec & VocabBridge
// ---------------------------------------------------------------------------

pub(crate) const BVOCAB_MAGIC: [u8; 5] = *b"BVOCB";
const BVOCAB_VERSION: u16 = 1;
const MAX_BVOCAB_SIZE: usize = 262_144;
const BVOCAB_HEADER_LEN: usize = 5 + 2 + 4;
const BVOCAB_CRC_LEN: usize = 4;

#[derive(Clone, Debug)]
pub(crate) struct BvocabTable {
    pieces: Vec<Vec<u8>>,
    merge_ranks: Vec<u32>,
    piece_to_id: HashMap<Vec<u8>, u32>,
    max_piece_len: usize,
    byte_fallback: [Option<u32>; 256],
}

#[cfg_attr(not(test), allow(dead_code))]
impl BvocabTable {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let min_len = BVOCAB_HEADER_LEN + BVOCAB_CRC_LEN;
        if bytes.len() < min_len {
            return Err(format!(
                "bvocab buffer too short: {} bytes (minimum {min_len})",
                bytes.len()
            ));
        }
        if bytes[..5] != BVOCAB_MAGIC {
            return Err("bvocab invalid magic header".to_string());
        }

        let version = u16::from_le_bytes([bytes[5], bytes[6]]);
        if version != BVOCAB_VERSION {
            return Err(format!(
                "bvocab unsupported version: {version} (expected {BVOCAB_VERSION})"
            ));
        }

        let token_count_u32 = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        let token_count = token_count_u32 as usize;
        if token_count > MAX_BVOCAB_SIZE {
            return Err(format!(
                "bvocab token_count {token_count} exceeds maximum {MAX_BVOCAB_SIZE}"
            ));
        }

        let payload_end = bytes.len() - BVOCAB_CRC_LEN;
        let stored_crc = u32::from_le_bytes([
            bytes[payload_end],
            bytes[payload_end + 1],
            bytes[payload_end + 2],
            bytes[payload_end + 3],
        ]);
        let computed_crc = crc32_ieee(&bytes[..payload_end]);
        if computed_crc != stored_crc {
            return Err(format!(
                "bvocab crc32 mismatch: stored 0x{stored_crc:08x}, computed 0x{computed_crc:08x}"
            ));
        }

        let mut pieces = Vec::with_capacity(token_count);
        let mut merge_ranks = Vec::with_capacity(token_count);
        let mut piece_to_id = HashMap::with_capacity(token_count);
        let mut max_piece_len = 0usize;
        let mut byte_fallback = [None; 256];

        let mut offset = BVOCAB_HEADER_LEN;
        for idx in 0..token_count_u32 {
            let entry_header_end = offset
                .checked_add(6)
                .ok_or_else(|| "bvocab offset overflow".to_string())?;
            if entry_header_end > payload_end {
                return Err(format!(
                    "bvocab truncated entry header at token index {idx}"
                ));
            }
            let piece_len = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
            let merge_rank = u32::from_le_bytes([
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
            ]);
            offset = entry_header_end;

            let piece_end = offset
                .checked_add(piece_len)
                .ok_or_else(|| "bvocab piece offset overflow".to_string())?;
            if piece_end > payload_end {
                return Err(format!("bvocab truncated piece bytes at token index {idx}"));
            }
            let piece = bytes[offset..piece_end].to_vec();
            offset = piece_end;

            if piece.len() > max_piece_len {
                max_piece_len = piece.len();
            }
            if piece.len() == 1 && byte_fallback[usize::from(piece[0])].is_none() {
                byte_fallback[usize::from(piece[0])] = Some(idx);
            }
            piece_to_id.entry(piece.clone()).or_insert(idx);
            pieces.push(piece);
            merge_ranks.push(merge_rank);
        }

        if offset != payload_end {
            return Err(format!(
                "bvocab trailing unparsed bytes: consumed {offset}, expected {payload_end}"
            ));
        }

        Ok(Self {
            pieces,
            merge_ranks,
            piece_to_id,
            max_piece_len,
            byte_fallback,
        })
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BVOCAB_MAGIC);
        out.extend_from_slice(&BVOCAB_VERSION.to_le_bytes());
        let token_count = u32::try_from(self.pieces.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&token_count.to_le_bytes());

        for (idx, piece) in self.pieces.iter().enumerate() {
            let piece_len = u16::try_from(piece.len()).unwrap_or(u16::MAX);
            let merge_rank = self.merge_ranks.get(idx).copied().unwrap_or(idx as u32);
            out.extend_from_slice(&piece_len.to_le_bytes());
            out.extend_from_slice(&merge_rank.to_le_bytes());
            out.extend_from_slice(&piece[..usize::from(piece_len)]);
        }

        let crc = crc32_ieee(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub(crate) fn from_pieces(pieces: &[Vec<u8>]) -> Result<Self, String> {
        if pieces.len() > MAX_BVOCAB_SIZE {
            return Err(format!(
                "bvocab piece count {} exceeds maximum {MAX_BVOCAB_SIZE}",
                pieces.len()
            ));
        }

        let mut owned_pieces = Vec::with_capacity(pieces.len());
        let mut merge_ranks = Vec::with_capacity(pieces.len());
        let mut piece_to_id = HashMap::with_capacity(pieces.len());
        let mut max_piece_len = 0usize;
        let mut byte_fallback = [None; 256];

        for (idx, piece) in pieces.iter().enumerate() {
            if piece.len() > usize::from(u16::MAX) {
                return Err(format!(
                    "bvocab piece at index {idx} exceeds max length {} bytes",
                    u16::MAX
                ));
            }
            let id = idx as u32;
            if piece.len() > max_piece_len {
                max_piece_len = piece.len();
            }
            if piece.len() == 1 && byte_fallback[usize::from(piece[0])].is_none() {
                byte_fallback[usize::from(piece[0])] = Some(id);
            }
            piece_to_id.entry(piece.clone()).or_insert(id);
            owned_pieces.push(piece.clone());
            merge_ranks.push(id);
        }

        Ok(Self {
            pieces: owned_pieces,
            merge_ranks,
            piece_to_id,
            max_piece_len,
            byte_fallback,
        })
    }

    pub(crate) fn vocab_len(&self) -> usize {
        self.pieces.len()
    }

    pub(crate) fn token_bytes(&self, id: u32) -> Option<&[u8]> {
        self.pieces.get(id as usize).map(Vec::as_slice)
    }

    pub(crate) fn find_id(&self, piece: &[u8]) -> Option<u32> {
        self.piece_to_id.get(piece).copied()
    }

    pub(crate) fn encode_bytes(&self, input: &[u8]) -> Vec<u32> {
        let mut ids = Vec::new();
        let mut pos = 0usize;
        while pos < input.len() {
            let remaining = input.len() - pos;
            let limit = self.max_piece_len.min(remaining);
            let mut matched: Option<(usize, u32)> = None;

            for len in (1..=limit).rev() {
                if let Some(&id) = self.piece_to_id.get(&input[pos..pos + len]) {
                    matched = Some((len, id));
                    break;
                }
            }

            if let Some((len, id)) = matched {
                ids.push(id);
                pos += len;
            } else {
                let byte = input[pos];
                if let Some(fb_id) = self.byte_fallback[usize::from(byte)] {
                    ids.push(fb_id);
                }
                pos += 1;
            }
        }
        ids
    }

    pub(crate) fn decode_ids(&self, ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        for &id in ids {
            if let Some(bytes) = self.token_bytes(id) {
                out.extend_from_slice(bytes);
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
enum VocabBridgeBackend {
    Bvocab(Box<BvocabTable>),
    Dynamic(HashMap<String, u32>),
}

#[derive(Clone, Debug)]
pub(crate) struct VocabBridge {
    backend: VocabBridgeBackend,
}

impl VocabBridge {
    pub(crate) fn from_bvocab(table: BvocabTable) -> Self {
        Self {
            backend: VocabBridgeBackend::Bvocab(Box::new(table)),
        }
    }

    pub(crate) fn from_dynamic_map(map: HashMap<String, u32>) -> Self {
        Self {
            backend: VocabBridgeBackend::Dynamic(map),
        }
    }

    pub(crate) fn vocab_len(&self) -> usize {
        match &self.backend {
            VocabBridgeBackend::Bvocab(t) => t.vocab_len(),
            VocabBridgeBackend::Dynamic(m) => m.len(),
        }
    }

    pub(crate) fn map_piece_to_decoder_ids(&self, piece: &str) -> Vec<u32> {
        match &self.backend {
            VocabBridgeBackend::Bvocab(table) => table.encode_bytes(piece.as_bytes()),
            VocabBridgeBackend::Dynamic(map) => {
                if let Some(&id) = map.get(piece) {
                    return vec![id];
                }
                let mut ids = Vec::new();
                let mut buf = [0u8; 4];
                for ch in piece.chars() {
                    let s = ch.encode_utf8(&mut buf);
                    if let Some(&id) = map.get(s) {
                        ids.push(id);
                    }
                }
                ids
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Healed Lookahead Tree Grafting (<= 128 Nodes + 128-Bit Causal Masks)
// ---------------------------------------------------------------------------

pub(crate) const MAX_DRAFT_TREE_NODES: usize = 128;
pub(crate) const MAX_MTP_BRANCHES: usize = 8;
pub(crate) const MAX_MTP_LOOKAHEAD: usize = 4;
pub(crate) const DEFAULT_MIN_GRAFT_CONF_Q16: u32 = 16_384;

const Q16_ONE: u32 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DraftNodeOrigin {
    SuffixCorpus,
    NeuralMtp,
    HealedLookahead,
}

impl DraftNodeOrigin {
    fn as_str(self) -> &'static str {
        match self {
            Self::SuffixCorpus => "suffix_corpus",
            Self::NeuralMtp => "neural_mtp",
            Self::HealedLookahead => "healed_lookahead",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MtpBranchInput {
    pub(crate) pieces: Vec<String>,
    pub(crate) token_ids: Vec<u32>,
    pub(crate) confidence_q16: u32,
}

pub(crate) fn parse_mtp_branch_spec(spec: &str) -> Result<MtpBranchInput, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty MTP branch spec".to_string());
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut last_delim_colon: Option<usize> = None;
    while i < bytes.len() {
        if bytes[i] == b':' {
            if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                i += 2;
                continue;
            }
            last_delim_colon = Some(i);
        }
        i += 1;
    }

    let colon_pos = last_delim_colon
        .ok_or_else(|| format!("MTP branch spec missing ':score' delimiter: '{trimmed}'"))?;
    let pieces_part = &trimmed[..colon_pos];
    let score_part = trimmed[colon_pos + 1..].trim();

    let confidence_q16 = parse_score_q16(score_part)?;
    let pieces = split_escaped_pieces(pieces_part)?;

    Ok(MtpBranchInput {
        pieces,
        token_ids: Vec::new(),
        confidence_q16,
    })
}

pub(crate) fn parse_score_q16(raw: &str) -> Result<u32, String> {
    if raw.is_empty() {
        return Err("empty MTP branch score".to_string());
    }
    if let Some((int_str, frac_str)) = raw.split_once('.') {
        if frac_str.contains('.') {
            return Err(format!("invalid decimal score '{raw}'"));
        }
        if int_str.is_empty() || !int_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid integer part in score '{raw}'"));
        }
        if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid fractional part in score '{raw}'"));
        }
        let int_val = int_str
            .parse::<u32>()
            .map_err(|_| format!("score integer overflow in '{raw}'"))?;
        if int_val > 1 {
            return Err(format!("decimal score '{raw}' out of range 0.0..=1.0"));
        }
        if int_val == 1 {
            if frac_str.bytes().any(|b| b != b'0') {
                return Err(format!("decimal score '{raw}' out of range 0.0..=1.0"));
            }
            return Ok(Q16_ONE);
        }
        let max_digits = frac_str.len().min(9);
        let mut frac_val: u128 = 0;
        let mut scale: u128 = 1;
        for &b in &frac_str.as_bytes()[..max_digits] {
            frac_val = frac_val * 10 + u128::from(b - b'0');
            scale *= 10;
        }
        let q16 = ((frac_val * u128::from(Q16_ONE)) + (scale / 2)) / scale;
        Ok(u32::try_from(q16.min(u128::from(Q16_ONE))).unwrap_or(Q16_ONE))
    } else {
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid integer score '{raw}'"));
        }
        let val = raw
            .parse::<u32>()
            .map_err(|_| format!("score integer overflow in '{raw}'"))?;
        if val > Q16_ONE {
            return Err(format!("integer score '{raw}' out of range 0..={Q16_ONE}"));
        }
        Ok(val)
    }
}

fn split_escaped_pieces(raw: &str) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Err("MTP branch spec has no token pieces".to_string());
    }
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek()
                && (next == ',' || next == '\\')
            {
                current.push(next);
                chars.next();
                continue;
            }
            current.push(ch);
        } else if ch == ':' && chars.peek() == Some(&':') {
            current.push(':');
            chars.next();
        } else if ch == ',' {
            if !current.is_empty() {
                pieces.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }

    if !current.is_empty() {
        pieces.push(current);
    }
    if pieces.is_empty() {
        return Err("MTP branch spec has no non-empty token pieces".to_string());
    }
    Ok(pieces)
}

#[derive(Clone, Debug)]
pub(crate) struct DraftTreeNode {
    pub(crate) node_idx: u16,
    pub(crate) parent_idx: i16,
    pub(crate) token_id: u32,
    pub(crate) piece: String,
    pub(crate) origin: DraftNodeOrigin,
    pub(crate) score_q16: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct GraftedDraftTree {
    pub(crate) nodes: Vec<DraftTreeNode>,
    pub(crate) causal_mask_lo: Vec<u64>,
    pub(crate) causal_mask_hi: Vec<u64>,
    pub(crate) override_bypassed: bool,
    pub(crate) suffix_nodes: usize,
    pub(crate) mtp_seed_nodes: usize,
    pub(crate) healed_graft_nodes: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct CorpusChainInput {
    pub(crate) pieces: Vec<String>,
    pub(crate) token_ids: Vec<u32>,
    pub(crate) score_q16: u32,
}

struct TreeBuilder {
    nodes: Vec<DraftTreeNode>,
    children: HashMap<(i16, String), u16>,
}

impl TreeBuilder {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            children: HashMap::new(),
        }
    }

    fn insert_node(
        &mut self,
        parent_idx: i16,
        token_id: u32,
        piece: &str,
        origin: DraftNodeOrigin,
        score_q16: u32,
    ) -> Option<u16> {
        let key = (parent_idx, piece.to_string());
        if let Some(&existing_idx) = self.children.get(&key) {
            let node = &mut self.nodes[existing_idx as usize];
            if score_q16 > node.score_q16 {
                node.score_q16 = score_q16;
            }
            if node.token_id == 0 && token_id != 0 {
                node.token_id = token_id;
            }
            return Some(existing_idx);
        }

        if self.nodes.len() >= MAX_DRAFT_TREE_NODES {
            return None;
        }

        let node_idx = self.nodes.len() as u16;
        debug_assert!(parent_idx < node_idx as i16);
        self.nodes.push(DraftTreeNode {
            node_idx,
            parent_idx,
            token_id,
            piece: piece.to_string(),
            origin,
            score_q16: score_q16.min(Q16_ONE),
        });
        self.children.insert(key, node_idx);
        Some(node_idx)
    }

    fn insert_chain(
        &mut self,
        start_parent: i16,
        pieces: &[String],
        token_ids: &[u32],
        origin: DraftNodeOrigin,
        score_q16: u32,
        max_depth: usize,
    ) -> Vec<u16> {
        let mut path_indices = Vec::new();
        let mut parent = start_parent;
        for (depth, piece) in pieces.iter().take(max_depth).enumerate() {
            let token_id = token_ids.get(depth).copied().unwrap_or(0);
            if let Some(idx) = self.insert_node(parent, token_id, piece, origin, score_q16) {
                path_indices.push(idx);
                parent = idx as i16;
            } else {
                break;
            }
        }
        path_indices
    }
}

pub(crate) fn synthesize_grafted_tree<F>(
    prefix: &str,
    override_bypass: bool,
    direct_corpus_chains: &[CorpusChainInput],
    mtp_branches: &[MtpBranchInput],
    min_graft_conf_q16: u32,
    mut lookahead_proposer: F,
) -> GraftedDraftTree
where
    F: FnMut(&str) -> Vec<CorpusChainInput>,
{
    let mut builder = TreeBuilder::new();
    let capped_branches: Vec<&MtpBranchInput> =
        mtp_branches.iter().take(MAX_MTP_BRANCHES).collect();

    if !override_bypass {
        for chain in direct_corpus_chains {
            builder.insert_chain(
                -1,
                &chain.pieces,
                &chain.token_ids,
                DraftNodeOrigin::SuffixCorpus,
                chain.score_q16,
                MAX_MTP_LOOKAHEAD,
            );
        }
    }

    let mut branch_paths: Vec<Vec<u16>> = Vec::with_capacity(capped_branches.len());
    for branch in &capped_branches {
        let path = builder.insert_chain(
            -1,
            &branch.pieces,
            &branch.token_ids,
            DraftNodeOrigin::NeuralMtp,
            branch.confidence_q16,
            MAX_MTP_LOOKAHEAD,
        );
        branch_paths.push(path);
    }

    if !override_bypass {
        for (b_idx, branch) in capped_branches.iter().enumerate() {
            if branch.confidence_q16 < min_graft_conf_q16 {
                continue;
            }
            let max_k = branch.pieces.len().min(2);
            for k in 1..=max_k {
                if builder.nodes.len() >= MAX_DRAFT_TREE_NODES {
                    break;
                }
                let Some(&anchor_node_idx) = branch_paths[b_idx].get(k - 1) else {
                    break;
                };
                let mut extended_prefix = String::from(prefix);
                for piece in &branch.pieces[..k] {
                    extended_prefix.push_str(piece);
                }
                let continuations = lookahead_proposer(&extended_prefix);
                let remaining_depth = MAX_MTP_LOOKAHEAD.saturating_sub(k).max(1);
                for cont in &continuations {
                    if builder.nodes.len() >= MAX_DRAFT_TREE_NODES {
                        break;
                    }
                    let blended_score = ((u64::from(cont.score_q16)
                        * u64::from(branch.confidence_q16))
                        >> 16) as u32;
                    builder.insert_chain(
                        anchor_node_idx as i16,
                        &cont.pieces,
                        &cont.token_ids,
                        DraftNodeOrigin::HealedLookahead,
                        blended_score,
                        remaining_depth,
                    );
                }
            }
        }
    }

    let node_count = builder.nodes.len();
    let mut masks: Vec<u128> = Vec::with_capacity(node_count);
    let mut causal_mask_lo = Vec::with_capacity(node_count);
    let mut causal_mask_hi = Vec::with_capacity(node_count);

    let mut suffix_nodes = 0usize;
    let mut mtp_seed_nodes = 0usize;
    let mut healed_graft_nodes = 0usize;

    for (i, node) in builder.nodes.iter().enumerate() {
        match node.origin {
            DraftNodeOrigin::SuffixCorpus => suffix_nodes += 1,
            DraftNodeOrigin::NeuralMtp => mtp_seed_nodes += 1,
            DraftNodeOrigin::HealedLookahead => healed_graft_nodes += 1,
        }
        let self_bit = 1u128 << i;
        let mask_128 = if node.parent_idx < 0 {
            self_bit
        } else {
            masks[node.parent_idx as usize] | self_bit
        };
        masks.push(mask_128);
        causal_mask_lo.push(mask_128 as u64);
        causal_mask_hi.push((mask_128 >> 64) as u64);
    }

    GraftedDraftTree {
        nodes: builder.nodes,
        causal_mask_lo,
        causal_mask_hi,
        override_bypassed: override_bypass,
        suffix_nodes,
        mtp_seed_nodes,
        healed_graft_nodes,
    }
}

pub(crate) fn format_grafted_tree_json(tree: &GraftedDraftTree) -> JsonValue {
    let nodes_json = tree
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let lo = tree.causal_mask_lo.get(i).copied().unwrap_or(0);
            let hi = tree.causal_mask_hi.get(i).copied().unwrap_or(0);
            JsonValue::object(vec![
                ("node_idx", JsonValue::int(i64::from(node.node_idx))),
                ("parent_idx", JsonValue::int(i64::from(node.parent_idx))),
                ("token_id", JsonValue::int(i64::from(node.token_id))),
                ("piece", JsonValue::str(&node.piece)),
                ("origin", JsonValue::str(node.origin.as_str())),
                ("score_q16", JsonValue::int(i64::from(node.score_q16))),
                ("causal_mask_lo", JsonValue::str(&format!("0x{lo:016x}"))),
                ("causal_mask_hi", JsonValue::str(&format!("0x{hi:016x}"))),
            ])
        })
        .collect();

    JsonValue::object(vec![
        ("total_nodes", JsonValue::int(tree.nodes.len() as i64)),
        ("override_bypassed", JsonValue::Bool(tree.override_bypassed)),
        ("suffix_nodes", JsonValue::int(tree.suffix_nodes as i64)),
        ("mtp_seed_nodes", JsonValue::int(tree.mtp_seed_nodes as i64)),
        (
            "healed_graft_nodes",
            JsonValue::int(tree.healed_graft_nodes as i64),
        ),
        ("nodes", JsonValue::Array(nodes_json)),
    ])
}

pub(crate) fn format_grafted_tree_text(tree: &GraftedDraftTree) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "grafted_tree nodes={} override_bypassed={} suffix={} mtp_seed={} healed={}",
        tree.nodes.len(),
        tree.override_bypassed,
        tree.suffix_nodes,
        tree.mtp_seed_nodes,
        tree.healed_graft_nodes
    );
    for (i, node) in tree.nodes.iter().enumerate() {
        let lo = tree.causal_mask_lo.get(i).copied().unwrap_or(0);
        let hi = tree.causal_mask_hi.get(i).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "  [{:03}] parent={:>3} tok={} origin={} score_q16={} mask=0x{hi:016x}_{lo:016x} piece={:?}",
            node.node_idx,
            node.parent_idx,
            node.token_id,
            node.origin.as_str(),
            node.score_q16,
            node.piece
        );
    }
    out
}

// ---------------------------------------------------------------------------
// 3. 25,000-Byte (200,000-Token) Quarantine Bitmask DFA
// ---------------------------------------------------------------------------

pub(crate) const MAX_BITMASK_VOCAB: usize = 200_000;
pub(crate) const BITMASK_U64_WORDS: usize = 3_125;

#[derive(Clone, Debug)]
pub(crate) struct VocabBitmask200k {
    words: Box<[u64; BITMASK_U64_WORDS]>,
    vocab_size: usize,
}

#[cfg_attr(not(test), allow(dead_code))]
impl VocabBitmask200k {
    pub(crate) fn allow_all(vocab_size: usize) -> Self {
        let clamped = vocab_size.min(MAX_BITMASK_VOCAB);
        let mut words: Box<[u64; BITMASK_U64_WORDS]> = vec![0u64; BITMASK_U64_WORDS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("BITMASK_U64_WORDS length is fixed"));

        let full_words = clamped / 64;
        let rem_bits = clamped % 64;
        for word in &mut words[..full_words] {
            *word = u64::MAX;
        }
        if rem_bits > 0 && full_words < BITMASK_U64_WORDS {
            words[full_words] = (1u64 << rem_bits) - 1;
        }

        Self {
            words,
            vocab_size: clamped,
        }
    }

    pub(crate) fn ban_token(&mut self, token_id: u32) {
        let idx = token_id as usize;
        if idx >= self.vocab_size {
            return;
        }
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        self.words[word_idx] &= !(1u64 << bit_idx);
    }

    pub(crate) fn apply_ban_mask(&mut self, ban: &VocabBitmask200k) {
        for i in 0..BITMASK_U64_WORDS {
            self.words[i] &= !ban.words[i];
        }
    }

    pub(crate) fn is_allowed(&self, token_id: u32) -> bool {
        let idx = token_id as usize;
        if idx >= self.vocab_size {
            return false;
        }
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        (self.words[word_idx] & (1u64 << bit_idx)) != 0
    }

    pub(crate) fn allowed_count(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub(crate) fn banned_count(&self) -> usize {
        self.vocab_size.saturating_sub(self.allowed_count())
    }

    pub(crate) fn vocab_size(&self) -> usize {
        self.vocab_size
    }

    pub(crate) fn from_bytes_le(bytes: &[u8], vocab_size: usize) -> Result<Self, String> {
        let expected = BITMASK_U64_WORDS * 8;
        if bytes.len() != expected {
            return Err(format!(
                "expected {expected} raw bitmask bytes, got {}",
                bytes.len()
            ));
        }
        let clamped = vocab_size.min(MAX_BITMASK_VOCAB);
        let mut words: Box<[u64; BITMASK_U64_WORDS]> = vec![0u64; BITMASK_U64_WORDS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("BITMASK_U64_WORDS length is fixed"));
        for (i, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            words[i] = u64::from_le_bytes(*chunk);
        }
        let full_words = clamped / 64;
        let rem_bits = clamped % 64;
        if full_words < BITMASK_U64_WORDS {
            if rem_bits > 0 {
                words[full_words] &= (1u64 << rem_bits) - 1;
                for w in &mut words[full_words + 1..] {
                    *w = 0;
                }
            } else {
                for w in &mut words[full_words..] {
                    *w = 0;
                }
            }
        }
        Ok(Self {
            words,
            vocab_size: clamped,
        })
    }

    pub(crate) fn to_bytes_le(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BITMASK_U64_WORDS * 8);
        for &word in self.words.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out
    }

    pub(crate) fn to_rle_hex_summary(&self) -> String {
        let mut out = String::new();
        let mut current_val = self.words[0];
        let mut run_len = 1usize;

        for &word in &self.words[1..] {
            if word == current_val {
                run_len += 1;
            } else {
                if !out.is_empty() {
                    out.push(',');
                }
                let _ = write!(out, "{current_val:016x}x{run_len}");
                current_val = word;
                run_len = 1;
            }
        }
        if !out.is_empty() {
            out.push(',');
        }
        let _ = write!(out, "{current_val:016x}x{run_len}");
        out
    }
}

pub(crate) fn compile_quarantine_bitmask(
    vocab_size: usize,
    override_bypass: bool,
    forbidden_token_ids: &[u32],
) -> VocabBitmask200k {
    let mut mask = VocabBitmask200k::allow_all(vocab_size);
    if !override_bypass {
        for &token_id in forbidden_token_ids {
            mask.ban_token(token_id);
        }
    }
    mask
}

pub(crate) fn format_bitmask_json(
    mask: &VocabBitmask200k,
    forbidden_identifiers: &[String],
) -> JsonValue {
    let ids_json = forbidden_identifiers
        .iter()
        .map(|s| JsonValue::str(s))
        .collect();

    JsonValue::object(vec![
        ("vocab_size", JsonValue::int(mask.vocab_size as i64)),
        ("byte_len", JsonValue::int((BITMASK_U64_WORDS * 8) as i64)),
        ("allowed_count", JsonValue::int(mask.allowed_count() as i64)),
        ("banned_count", JsonValue::int(mask.banned_count() as i64)),
        ("forbidden_identifiers", JsonValue::Array(ids_json)),
        (
            "rle_hex_summary",
            JsonValue::str(&mask.to_rle_hex_summary()),
        ),
    ])
}

// ---------------------------------------------------------------------------
// 3b. Zero-JSON Binary Mask (`LSMK`) & Graft (`LSGF`) Codecs and HTTP IPC
// ---------------------------------------------------------------------------

pub(crate) const BITMASK_RAW_BYTES: usize = BITMASK_U64_WORDS * 8;
pub(crate) const LSMK_HEADER_BYTES: usize = 24;
pub(crate) const LSMK_FRAMED_BYTES: usize = LSMK_HEADER_BYTES + BITMASK_RAW_BYTES;
pub(crate) const LSMK_MAGIC: [u8; 4] = *b"LSMK";

pub(crate) const LSGF_HEADER_BYTES: usize = 16;
pub(crate) const LSGF_NODE_BYTES: usize = 36;
pub(crate) const LSGF_MAGIC: [u8; 4] = *b"LSGF";

impl DraftNodeOrigin {
    fn to_u8(self) -> u8 {
        match self {
            Self::SuffixCorpus => 0,
            Self::NeuralMtp => 1,
            Self::HealedLookahead => 2,
        }
    }

    fn from_u8(code: u8) -> Result<Self, String> {
        match code {
            0 => Ok(Self::SuffixCorpus),
            1 => Ok(Self::NeuralMtp),
            2 => Ok(Self::HealedLookahead),
            other => Err(format!("invalid LSGF DraftNodeOrigin code: {other}")),
        }
    }
}

/// Encodes a [`VocabBitmask200k`] as either raw `25,000` LE bytes (`raw_only = true`)
/// or a `25,024`-byte `LSMK` v1 binary frame (`raw_only = false`).
pub(crate) fn encode_lsmk_framed_bitmask(
    mask: &VocabBitmask200k,
    oracle_epoch: u64,
    raw_only: bool,
) -> Vec<u8> {
    let raw = mask.to_bytes_le();
    if raw_only {
        return raw;
    }
    let mut out = Vec::with_capacity(LSMK_FRAMED_BYTES);
    out.extend_from_slice(&LSMK_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(mask.vocab_size() as u32).to_le_bytes());
    out.extend_from_slice(&(mask.banned_count() as u32).to_le_bytes());
    out.extend_from_slice(&oracle_epoch.to_le_bytes());
    out.extend_from_slice(&raw);
    out
}

/// Decodes a `25,024`-byte `LSMK` v1 binary frame into `(mask, oracle_epoch, vocab_size, banned_count)`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_lsmk_framed_bitmask(
    bytes: &[u8],
) -> Result<(VocabBitmask200k, u64, u32, u32), String> {
    if bytes.len() != LSMK_FRAMED_BYTES {
        return Err(format!(
            "invalid LSMK length: expected {LSMK_FRAMED_BYTES}, got {}",
            bytes.len()
        ));
    }
    if bytes[..4] != LSMK_MAGIC {
        return Err("invalid LSMK magic".to_string());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != 1 {
        return Err(format!("unsupported LSMK version: {version}"));
    }
    let vocab_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let banned_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let oracle_epoch = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let mask = VocabBitmask200k::from_bytes_le(&bytes[LSMK_HEADER_BYTES..], vocab_size as usize)?;
    Ok((mask, oracle_epoch, vocab_size, banned_count))
}

fn compute_node_depth(nodes: &[DraftTreeNode], idx: usize) -> u16 {
    let mut depth = 0u16;
    let mut cur = nodes.get(idx).map(|n| n.parent_idx).unwrap_or(-1);
    let mut steps = 0usize;
    while cur >= 0 && steps < MAX_DRAFT_TREE_NODES {
        let p = cur as usize;
        let Some(parent) = nodes.get(p) else {
            break;
        };
        depth = depth.saturating_add(1);
        cur = parent.parent_idx;
        steps += 1;
    }
    depth
}

/// Encodes a [`GraftedDraftTree`] into the compact zero-JSON `LSGF` v1 binary frame.
pub(crate) fn encode_lsgf_binary_tree(tree: &GraftedDraftTree) -> Vec<u8> {
    let mut string_table = Vec::<u8>::new();
    let mut node_records = Vec::with_capacity(tree.nodes.len() * LSGF_NODE_BYTES);

    for (i, node) in tree.nodes.iter().enumerate() {
        let piece_bytes = node.piece.as_bytes();
        let offset_usize = string_table.len().min(u16::MAX as usize);
        let max_len = (u16::MAX as usize).saturating_sub(offset_usize);
        let piece_len_usize = piece_bytes.len().min(max_len);
        if piece_len_usize > 0 {
            string_table.extend_from_slice(&piece_bytes[..piece_len_usize]);
        }

        let depth = compute_node_depth(&tree.nodes, i);
        let mask_lo = tree.causal_mask_lo.get(i).copied().unwrap_or(0);
        let mask_hi = tree.causal_mask_hi.get(i).copied().unwrap_or(0);

        node_records.extend_from_slice(&node.node_idx.to_le_bytes());
        node_records.extend_from_slice(&node.parent_idx.to_le_bytes());
        node_records.extend_from_slice(&depth.to_le_bytes());
        node_records.push(node.origin.to_u8());
        node_records.push(0);
        node_records.extend_from_slice(&node.token_id.to_le_bytes());
        node_records.extend_from_slice(&node.score_q16.to_le_bytes());
        node_records.extend_from_slice(&mask_lo.to_le_bytes());
        node_records.extend_from_slice(&mask_hi.to_le_bytes());
        node_records.extend_from_slice(&(offset_usize as u16).to_le_bytes());
        node_records.extend_from_slice(&(piece_len_usize as u16).to_le_bytes());
    }

    let flags: u8 = u8::from(tree.override_bypassed);
    let mut out = Vec::with_capacity(LSGF_HEADER_BYTES + node_records.len() + string_table.len());
    out.extend_from_slice(&LSGF_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(tree.nodes.len() as u16).to_le_bytes());
    out.extend_from_slice(&(string_table.len() as u32).to_le_bytes());
    out.push(flags);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&node_records);
    out.extend_from_slice(&string_table);
    out
}

/// Decodes a `LSGF` v1 binary frame back into a [`GraftedDraftTree`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_lsgf_binary_tree(bytes: &[u8]) -> Result<GraftedDraftTree, String> {
    if bytes.len() < LSGF_HEADER_BYTES {
        return Err("LSGF frame shorter than 16-byte header".to_string());
    }
    if bytes[..4] != LSGF_MAGIC {
        return Err("invalid LSGF magic".to_string());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != 1 {
        return Err(format!("unsupported LSGF version: {version}"));
    }
    let node_count = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    if node_count > MAX_DRAFT_TREE_NODES {
        return Err(format!(
            "LSGF node_count {node_count} exceeds MAX_DRAFT_TREE_NODES ({MAX_DRAFT_TREE_NODES})"
        ));
    }
    let str_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let override_bypassed = (bytes[12] & 1) != 0;

    let nodes_end = LSGF_HEADER_BYTES
        .checked_add(
            node_count
                .checked_mul(LSGF_NODE_BYTES)
                .ok_or_else(|| "LSGF node section overflow".to_string())?,
        )
        .ok_or_else(|| "LSGF section offset overflow".to_string())?;
    let expected_total = nodes_end
        .checked_add(str_len)
        .ok_or_else(|| "LSGF string table overflow".to_string())?;
    if bytes.len() != expected_total {
        return Err(format!(
            "invalid LSGF total length: expected {expected_total}, got {}",
            bytes.len()
        ));
    }

    let str_table = &bytes[nodes_end..expected_total];
    let mut nodes = Vec::with_capacity(node_count);
    let mut causal_mask_lo = Vec::with_capacity(node_count);
    let mut causal_mask_hi = Vec::with_capacity(node_count);
    let mut suffix_nodes = 0usize;
    let mut mtp_seed_nodes = 0usize;
    let mut healed_graft_nodes = 0usize;

    for i in 0..node_count {
        let off = LSGF_HEADER_BYTES + i * LSGF_NODE_BYTES;
        let rec = &bytes[off..off + LSGF_NODE_BYTES];
        let node_idx = u16::from_le_bytes([rec[0], rec[1]]);
        let parent_idx = i16::from_le_bytes([rec[2], rec[3]]);
        let origin = DraftNodeOrigin::from_u8(rec[6])?;
        match origin {
            DraftNodeOrigin::SuffixCorpus => suffix_nodes += 1,
            DraftNodeOrigin::NeuralMtp => mtp_seed_nodes += 1,
            DraftNodeOrigin::HealedLookahead => healed_graft_nodes += 1,
        }
        let token_id = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
        let score_q16 = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
        let mask_lo = u64::from_le_bytes([
            rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
        ]);
        let mask_hi = u64::from_le_bytes([
            rec[24], rec[25], rec[26], rec[27], rec[28], rec[29], rec[30], rec[31],
        ]);
        let piece_offset = u16::from_le_bytes([rec[32], rec[33]]) as usize;
        let piece_len = u16::from_le_bytes([rec[34], rec[35]]) as usize;
        let piece_end = piece_offset
            .checked_add(piece_len)
            .ok_or_else(|| "LSGF piece offset overflow".to_string())?;
        if piece_end > str_table.len() {
            return Err("LSGF piece slice out of bounds".to_string());
        }
        let piece = std::str::from_utf8(&str_table[piece_offset..piece_end])
            .map_err(|_| "LSGF piece is not valid UTF-8".to_string())?
            .to_string();

        nodes.push(DraftTreeNode {
            node_idx,
            parent_idx,
            token_id,
            piece,
            origin,
            score_q16,
        });
        causal_mask_lo.push(mask_lo);
        causal_mask_hi.push(mask_hi);
    }

    Ok(GraftedDraftTree {
        nodes,
        causal_mask_lo,
        causal_mask_hi,
        override_bypassed,
        suffix_nodes,
        mtp_seed_nodes,
        healed_graft_nodes,
    })
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if crate::crypto::url_decode(k) == key {
            return Some(crate::crypto::url_decode(v));
        }
    }
    None
}

fn check_mtp_binary_http_auth<W: std::io::Write>(
    stream: &mut crate::http::HttpConn<'_, W>,
    peer_addr: Option<std::net::SocketAddr>,
    req: &crate::http::HttpRequest,
    base_url: &str,
    state: &crate::oauth::AppState,
) -> std::io::Result<bool> {
    if let Err((status, reason, msg)) =
        crate::oauth::check_mcp_auth(peer_addr, &req.headers, base_url, state)
    {
        crate::logging::security_log(&format!(
            "rejected {status} method={} path={} reason={msg:?}",
            req.method,
            crate::logging::truncate_log_val(&req.path, 80)
        ));
        let body = format!(r#"{{"error":{}}}"#, crate::json::json_escape(msg));
        let safe_base_url = crate::oauth::sanitize_www_auth_base_url(base_url);
        let www_auth = format!(
            r#"Bearer resource_metadata="{safe_base_url}/.well-known/oauth-protected-resource/mcp", scope="{}""#,
            crate::config::DEFAULT_SCOPE
        );
        let extra = if status == 401 {
            vec![("WWW-Authenticate", www_auth.as_str())]
        } else {
            vec![]
        };
        crate::http::write_http_response(
            stream,
            status,
            reason,
            "application/json",
            &extra,
            body.as_bytes(),
        )?;
        return Ok(false);
    }
    Ok(true)
}

fn resolve_http_vocab_bridge(
    config: &crate::config::Config,
    bvocab_rel: Option<&str>,
    mtp_idx: &crate::mtp::MtpSuffixIndex,
) -> Result<VocabBridge, String> {
    const MAX_BVOCAB_FILE_BYTES: u64 = 16 * 1024 * 1024;
    if let Some(raw_rel) = bvocab_rel.map(str::trim).filter(|s| !s.is_empty()) {
        let abs = crate::tools::resolve_config_real_path(config, raw_rel, true)?;
        let meta = std::fs::metadata(&abs)
            .map_err(|e| format!("failed to stat bvocab '{raw_rel}': {e}"))?;
        if !meta.is_file() || meta.len() > MAX_BVOCAB_FILE_BYTES {
            return Err(format!(
                "bvocab '{raw_rel}' must be a regular file <= 16 MiB"
            ));
        }
        let bytes =
            std::fs::read(&abs).map_err(|e| format!("failed to read bvocab '{raw_rel}': {e}"))?;
        let table = BvocabTable::from_bytes(&bytes)?;
        Ok(VocabBridge::from_bvocab(table))
    } else {
        Ok(VocabBridge::from_dynamic_map(
            mtp_idx.tokenizer().piece_id_map(),
        ))
    }
}

fn collect_workspace_mtp_files(
    config: &crate::config::Config,
) -> Vec<(String, std::path::PathBuf)> {
    const MAX_MTP_HTTP_FILES: usize = 4_000;
    let mut out = Vec::new();
    for mount in config.effective_mounts() {
        if out.len() >= MAX_MTP_HTTP_FILES {
            break;
        }
        let rem = MAX_MTP_HTTP_FILES - out.len();
        let mut sub = Vec::new();
        crate::tools::collect_workspace_files(&mount.path, &mount.path, false, &mut sub, rem);
        let multi = config.is_virtual_multi_root();
        for (rel, abs) in sub {
            let display = if multi {
                format!("{}/{rel}", mount.name)
            } else {
                rel
            };
            out.push((display, abs));
        }
    }
    out
}

/// Authenticated HTTP handler for `GET /mtp/bitmask.bin`.
///
/// Serves either a `25,024`-byte `LSMK` v1 binary frame (default) or raw
/// `25,000` little-endian bitmask bytes (`?raw=1`), computed live from the
/// workspace `ValidityOracle` quarantine state.
pub(crate) fn handle_mtp_bitmask_bin<W: std::io::Write>(
    stream: &mut crate::http::HttpConn<'_, W>,
    peer_addr: Option<std::net::SocketAddr>,
    req: &crate::http::HttpRequest,
    base_url: &str,
    state: &crate::oauth::AppState,
) -> std::io::Result<()> {
    if !check_mtp_binary_http_auth(stream, peer_addr, req, base_url, state)? {
        return Ok(());
    }
    let raw_only = parse_query_param(&req.query, "raw")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let vocab_override = match parse_query_param(&req.query, "vocab_size") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if (1..=MAX_BITMASK_VOCAB).contains(&n) => Some(n),
            _ => {
                return crate::http::write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[("Cache-Control", "no-store")],
                    br#"{"error":"vocab_size must be an integer in 1..=200000"}"#,
                );
            }
        },
    };
    let bvocab = parse_query_param(&req.query, "bvocab");
    let instruction = parse_query_param(&req.query, "instruction");

    let files = collect_workspace_mtp_files(&state.config);
    let mtp_idx = crate::mtp::load_or_build_mtp_index(
        &state.config.root,
        state.config.state_dir.as_deref(),
        &files,
    );
    let bridge = match resolve_http_vocab_bridge(&state.config, bvocab.as_deref(), &mtp_idx) {
        Ok(b) => b,
        Err(msg) => {
            let body = format!(r#"{{"error":{}}}"#, crate::json::json_escape(&msg));
            return crate::http::write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[("Cache-Control", "no-store")],
                body.as_bytes(),
            );
        }
    };

    let override_bypass = instruction
        .as_deref()
        .is_some_and(crate::mtp::has_override_intent);
    let active_ids =
        mtp_idx.active_identifiers(&state.config.root, state.config.state_dir.as_deref());
    let forbidden = if override_bypass {
        Vec::new()
    } else {
        crate::mtp::active_forbidden_identifiers(
            &state.config.root,
            state.config.state_dir.as_deref(),
            &active_ids,
        )
    };
    let mut tids = std::collections::BTreeSet::new();
    for ident in &forbidden {
        for id in bridge.map_piece_to_decoder_ids(ident) {
            tids.insert(id);
        }
    }
    let tids_vec: Vec<u32> = tids.into_iter().collect();
    let vocab_sz = vocab_override
        .unwrap_or_else(|| bridge.vocab_len().max(1))
        .min(MAX_BITMASK_VOCAB);
    let mask = compile_quarantine_bitmask(vocab_sz, override_bypass, &tids_vec);
    let epoch =
        crate::mtp::current_oracle_epoch(&state.config.root, state.config.state_dir.as_deref());
    let payload = encode_lsmk_framed_bitmask(&mask, epoch, raw_only);

    crate::http::write_http_response(
        stream,
        200,
        "OK",
        "application/octet-stream",
        &[("Cache-Control", "no-store")],
        &payload,
    )
}

/// Authenticated HTTP handler for `POST /mtp/graft.bin`.
///
/// Accepts `{ "prefix": "...", "mtp_branches": ["..."], "bvocab_path": "...", "instruction": "...", "max_tokens": 48 }`
/// and returns the zero-JSON `LSGF` v1 binary grafted draft tree (`application/octet-stream`).
pub(crate) fn handle_mtp_graft_bin<W: std::io::Write>(
    stream: &mut crate::http::HttpConn<'_, W>,
    peer_addr: Option<std::net::SocketAddr>,
    req: &crate::http::HttpRequest,
    base_url: &str,
    state: &crate::oauth::AppState,
) -> std::io::Result<()> {
    if !check_mtp_binary_http_auth(stream, peer_addr, req, base_url, state)? {
        return Ok(());
    }
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return crate::http::write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[("Cache-Control", "no-store")],
            br#"{"error":"request body must be valid UTF-8 JSON"}"#,
        );
    };
    let parsed = match JsonValue::parse(body_str) {
        Ok(v @ JsonValue::Object(_)) => v,
        Ok(_) => {
            return crate::http::write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[("Cache-Control", "no-store")],
                br#"{"error":"request body must be a JSON object"}"#,
            );
        }
        Err(e) => {
            let body = format!(r#"{{"error":{}}}"#, crate::json::json_escape(&e));
            return crate::http::write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[("Cache-Control", "no-store")],
                body.as_bytes(),
            );
        }
    };

    let prefix = parsed
        .get("prefix")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let bvocab_path = parsed.get("bvocab_path").and_then(JsonValue::as_str);
    let instruction = parsed.get("instruction").and_then(JsonValue::as_str);
    let max_tokens = parsed
        .get("max_tokens")
        .and_then(JsonValue::as_u64)
        .map(|n| (n as usize).clamp(1, 256))
        .unwrap_or(48);

    let raw_branches: Vec<String> = match parsed.get("mtp_branches") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(arr)) => {
            if arr.len() > MAX_MTP_BRANCHES {
                return crate::http::write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[("Cache-Control", "no-store")],
                    br#"{"error":"mtp_branches exceeds maximum of 8 entries"}"#,
                );
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return crate::http::write_http_response(
                        stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[("Cache-Control", "no-store")],
                        br#"{"error":"mtp_branches items must be strings"}"#,
                    );
                };
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            return crate::http::write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[("Cache-Control", "no-store")],
                br#"{"error":"mtp_branches must be an array of strings"}"#,
            );
        }
    };

    let files = collect_workspace_mtp_files(&state.config);
    let mtp_idx = crate::mtp::load_or_build_mtp_index(
        &state.config.root,
        state.config.state_dir.as_deref(),
        &files,
    );
    let bridge = match resolve_http_vocab_bridge(&state.config, bvocab_path, &mtp_idx) {
        Ok(b) => b,
        Err(msg) => {
            let body = format!(r#"{{"error":{}}}"#, crate::json::json_escape(&msg));
            return crate::http::write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                &[("Cache-Control", "no-store")],
                body.as_bytes(),
            );
        }
    };

    let mut parsed_branches = Vec::with_capacity(raw_branches.len());
    for raw_b in &raw_branches {
        let mut b = match parse_mtp_branch_spec(raw_b) {
            Ok(b) => b,
            Err(msg) => {
                let body = format!(r#"{{"error":{}}}"#, crate::json::json_escape(&msg));
                return crate::http::write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[("Cache-Control", "no-store")],
                    body.as_bytes(),
                );
            }
        };
        b.token_ids = b
            .pieces
            .iter()
            .map(|p| {
                bridge
                    .map_piece_to_decoder_ids(p)
                    .into_iter()
                    .next()
                    .unwrap_or(0)
            })
            .collect();
        parsed_branches.push(b);
    }

    let override_bypass = instruction.is_some_and(crate::mtp::has_override_intent);

    let to_chains = |cands: Vec<crate::mtp::MtpContinuationCandidate>| {
        cands
            .into_iter()
            .map(|c| {
                let pieces =
                    crate::mtp::tokenize_pieces(&c.continuation, crate::symbols::SourceLang::Rust);
                let tids = pieces
                    .iter()
                    .map(|p| {
                        bridge
                            .map_piece_to_decoder_ids(p)
                            .into_iter()
                            .next()
                            .unwrap_or(0)
                    })
                    .collect();
                CorpusChainInput {
                    pieces,
                    token_ids: tids,
                    score_q16: c.confidence_lcb_q16,
                }
            })
            .collect::<Vec<_>>()
    };

    let direct_cands = if override_bypass || prefix.is_empty() {
        Vec::new()
    } else {
        crate::mtp::propose_continuations(
            &mtp_idx,
            &state.config.root,
            state.config.state_dir.as_deref(),
            prefix,
            None,
            max_tokens,
            4,
        )
    };
    let direct_chains = to_chains(direct_cands);

    let tree = synthesize_grafted_tree(
        prefix,
        override_bypass,
        &direct_chains,
        &parsed_branches,
        DEFAULT_MIN_GRAFT_CONF_Q16,
        |ext_prefix| {
            let cands = crate::mtp::propose_continuations(
                &mtp_idx,
                &state.config.root,
                state.config.state_dir.as_deref(),
                ext_prefix,
                None,
                max_tokens,
                3,
            );
            to_chains(cands)
        },
    );

    let payload = encode_lsgf_binary_tree(&tree);
    crate::http::write_http_response(
        stream,
        200,
        "OK",
        "application/octet-stream",
        &[("Cache-Control", "no-store")],
        &payload,
    )
}

// ---------------------------------------------------------------------------
// 4. Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bvocab() -> BvocabTable {
        let mut pieces: Vec<Vec<u8>> = (0u8..=255u8).map(|b| vec![b]).collect();
        for tok in [
            "fn ",
            "let ",
            "mut ",
            "pub(crate)",
            "日本語",
            "テスト",
            "localscale",
        ] {
            pieces.push(tok.as_bytes().to_vec());
        }
        BvocabTable::from_pieces(&pieces).expect("sample vocab should build")
    }

    #[test]
    fn bvocab_roundtrip_ascii_utf8_and_rust_code() {
        let vocab = sample_bvocab();
        assert_eq!(vocab.vocab_len(), 263);

        let serialized = vocab.to_bytes();
        assert_eq!(&serialized[..5], &BVOCAB_MAGIC);
        let decoded_vocab = BvocabTable::from_bytes(&serialized).expect("valid bvocab bytes");
        assert_eq!(decoded_vocab.vocab_len(), vocab.vocab_len());
        assert_eq!(
            decoded_vocab.find_id("日本語".as_bytes()),
            vocab.find_id("日本語".as_bytes())
        );

        let sample = "pub(crate) fn main() { let mut x = \"日本語テスト localscale\"; }";
        let encoded = decoded_vocab.encode_bytes(sample.as_bytes());
        let decoded = decoded_vocab.decode_ids(&encoded);
        assert_eq!(String::from_utf8(decoded).expect("valid utf8"), sample);

        let bridge = VocabBridge::from_bvocab(decoded_vocab);
        let mapped = bridge.map_piece_to_decoder_ids("日本語");
        assert_eq!(mapped.len(), 1);
    }

    #[test]
    fn bvocab_fail_closed_validation() {
        let vocab = sample_bvocab();
        let valid = vocab.to_bytes();

        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert!(BvocabTable::from_bytes(&bad_magic).is_err());

        let truncated = &valid[..valid.len() - 5];
        assert!(BvocabTable::from_bytes(truncated).is_err());

        let mut flipped = valid.clone();
        flipped[12] ^= 0x01;
        assert!(BvocabTable::from_bytes(&flipped).is_err());

        let mut bad_ver = valid;
        bad_ver[5] = 2;
        bad_ver[6] = 0;
        let payload_end = bad_ver.len() - 4;
        let new_crc = crc32_ieee(&bad_ver[..payload_end]);
        bad_ver[payload_end..].copy_from_slice(&new_crc.to_le_bytes());
        assert!(BvocabTable::from_bytes(&bad_ver).is_err());
    }

    #[test]
    fn parse_mtp_branch_spec_deterministic_q16() {
        let b1 = parse_mtp_branch_spec("run,(:0.9").expect("valid branch");
        assert_eq!(b1.pieces, vec!["run", "("]);
        assert_eq!(b1.confidence_q16, 58_982);

        let b2 = parse_mtp_branch_spec("a,b:0.25").expect("valid branch");
        assert_eq!(b2.pieces, vec!["a", "b"]);
        assert_eq!(b2.confidence_q16, 16_384);

        let b3 = parse_mtp_branch_spec("foo\\,bar,ns::fn:32768").expect("escaped spec");
        assert_eq!(b3.pieces, vec!["foo,bar", "ns:fn"]);
        assert_eq!(b3.confidence_q16, 32_768);

        assert!(parse_mtp_branch_spec("a,b:1.5").is_err());
        assert!(parse_mtp_branch_spec("a,b:99999").is_err());
        assert!(parse_mtp_branch_spec("a,b:notanumber").is_err());
        assert!(parse_mtp_branch_spec("missing_score").is_err());
    }

    #[test]
    fn grafted_tree_normal_dedup_and_healed_lookahead() {
        let corpus_chains = vec![CorpusChainInput {
            pieces: vec!["let ".into(), "x".into(), " = 1".into()],
            token_ids: vec![10, 11, 12],
            score_q16: 50_000,
        }];
        let mtp_branches = vec![
            MtpBranchInput {
                pieces: vec!["let ".into(), "y".into()],
                token_ids: vec![10, 20],
                confidence_q16: 58_982,
            },
            MtpBranchInput {
                pieces: vec!["low".into()],
                token_ids: vec![30],
                confidence_q16: 4_000,
            },
        ];

        let mut seen_prefixes = Vec::new();
        let tree = synthesize_grafted_tree(
            "fn main() { ",
            false,
            &corpus_chains,
            &mtp_branches,
            DEFAULT_MIN_GRAFT_CONF_Q16,
            |ext| {
                seen_prefixes.push(ext.to_string());
                vec![CorpusChainInput {
                    pieces: vec![" = healed".into()],
                    token_ids: vec![99],
                    score_q16: 40_000,
                }]
            },
        );

        assert!(!tree.override_bypassed);
        assert_eq!(seen_prefixes, vec!["fn main() { let ", "fn main() { let y"]);
        assert!(tree.suffix_nodes >= 3);
        assert_eq!(tree.mtp_seed_nodes, 2);
        assert_eq!(tree.healed_graft_nodes, 2);
        assert_eq!(
            tree.suffix_nodes + tree.mtp_seed_nodes + tree.healed_graft_nodes,
            tree.nodes.len()
        );

        for (i, node) in tree.nodes.iter().enumerate() {
            assert_eq!(node.node_idx as usize, i);
            assert!(node.parent_idx < node.node_idx as i16);
        }

        let json = format_grafted_tree_json(&tree).to_json_string();
        assert!(json.contains("\"healed_graft_nodes\":2"));
        let text = format_grafted_tree_text(&tree);
        assert!(text.contains("healed=2"));
    }

    #[test]
    fn grafted_tree_128_bit_causal_mask_transitivity_above_64() {
        let mut chains = Vec::new();
        for c in 0..35usize {
            chains.push(CorpusChainInput {
                pieces: vec![
                    format!("r{c}"),
                    format!("a{c}"),
                    format!("b{c}"),
                    format!("c{c}"),
                ],
                token_ids: vec![
                    (c * 4 + 1) as u32,
                    (c * 4 + 2) as u32,
                    (c * 4 + 3) as u32,
                    (c * 4 + 4) as u32,
                ],
                score_q16: 32_768,
            });
        }

        let tree =
            synthesize_grafted_tree("", false, &chains, &[], DEFAULT_MIN_GRAFT_CONF_Q16, |_| {
                Vec::new()
            });
        assert_eq!(tree.nodes.len(), MAX_DRAFT_TREE_NODES);

        let mut high_nodes_checked = 0usize;
        for i in 0..tree.nodes.len() {
            let mask =
                u128::from(tree.causal_mask_lo[i]) | (u128::from(tree.causal_mask_hi[i]) << 64);
            assert_ne!(mask & (1u128 << i), 0);
            let mut cursor = tree.nodes[i].parent_idx;
            let mut expected = 1u128 << i;
            while cursor >= 0 {
                let p = cursor as usize;
                assert!(p < i);
                expected |= 1u128 << p;
                cursor = tree.nodes[p].parent_idx;
            }
            assert_eq!(mask, expected);
            if i >= 64 {
                assert_ne!(tree.causal_mask_hi[i], 0);
                high_nodes_checked += 1;
            }
        }
        assert_eq!(high_nodes_checked, 64);
    }

    #[test]
    fn grafted_tree_override_bypass_blocks_stale_corpus() {
        let corpus_chains = vec![CorpusChainInput {
            pieces: vec!["stale_corpus".into()],
            token_ids: vec![500],
            score_q16: 65_536,
        }];
        let mtp_branches = vec![MtpBranchInput {
            pieces: vec!["fresh".into(), "answer".into()],
            token_ids: vec![1, 2],
            confidence_q16: 60_000,
        }];

        let mut proposer_called = false;
        let tree = synthesize_grafted_tree(
            "prefix",
            true,
            &corpus_chains,
            &mtp_branches,
            DEFAULT_MIN_GRAFT_CONF_Q16,
            |_| {
                proposer_called = true;
                vec![CorpusChainInput {
                    pieces: vec!["leaked".into()],
                    token_ids: vec![999],
                    score_q16: 65_536,
                }]
            },
        );

        assert!(tree.override_bypassed);
        assert!(!proposer_called);
        assert_eq!(tree.suffix_nodes, 0);
        assert_eq!(tree.healed_graft_nodes, 0);
        assert_eq!(tree.mtp_seed_nodes, 2);
        assert!(
            tree.nodes
                .iter()
                .all(|n| n.origin == DraftNodeOrigin::NeuralMtp)
        );
    }

    #[test]
    fn vocab_bitmask_200k_layout_counts_and_override() {
        let vocab_size = 151_936usize;
        let mut mask = VocabBitmask200k::allow_all(vocab_size);
        let bytes = mask.to_bytes_le();
        assert_eq!(bytes.len(), 25_000);
        assert_eq!(mask.allowed_count(), vocab_size);
        assert_eq!(mask.banned_count(), 0);
        assert!(mask.is_allowed(0));
        assert!(mask.is_allowed((vocab_size - 1) as u32));
        assert!(!mask.is_allowed(vocab_size as u32));

        let forbidden = [42u32, 1_000u32, 151_935u32, 199_999u32];
        let compiled = compile_quarantine_bitmask(vocab_size, false, &forbidden);
        assert!(!compiled.is_allowed(42));
        assert!(!compiled.is_allowed(1_000));
        assert!(!compiled.is_allowed(151_935));
        assert_eq!(compiled.banned_count(), 3);
        assert_eq!(compiled.allowed_count(), vocab_size - 3);

        let mut ban_layer = VocabBitmask200k::allow_all(0);
        ban_layer.vocab_size = vocab_size;
        ban_layer.words[0] = 1u64 << 7;
        mask.apply_ban_mask(&ban_layer);
        assert!(!mask.is_allowed(7));
        assert_eq!(mask.banned_count(), 1);

        let bypassed = compile_quarantine_bitmask(vocab_size, true, &forbidden);
        assert_eq!(bypassed.banned_count(), 0);
        assert_eq!(bypassed.allowed_count(), vocab_size);

        let odd_vocab = 151_937usize;
        let odd_mask = VocabBitmask200k::allow_all(odd_vocab);
        assert_eq!(odd_mask.allowed_count(), odd_vocab);
        assert_eq!(odd_mask.banned_count(), 0);
        assert!(odd_mask.is_allowed(151_936));
        assert!(!odd_mask.is_allowed(151_937));

        let rle = compiled.to_rle_hex_summary();
        assert!(!rle.is_empty());
        let json = format_bitmask_json(&compiled, &["forbidden_sym".to_string()]).to_json_string();
        assert!(json.contains("\"byte_len\":25000"));
        assert!(json.contains("\"banned_count\":3"));
    }

    #[test]
    fn lsmk_and_lsgf_binary_codecs_roundtrip_exact() {
        let mut mask = VocabBitmask200k::allow_all(128_000);
        mask.ban_token(0);
        mask.ban_token(42);
        mask.ban_token(127_999);

        let raw = encode_lsmk_framed_bitmask(&mask, 11, true);
        assert_eq!(raw.len(), 25_000);

        let framed = encode_lsmk_framed_bitmask(&mask, 77, false);
        assert_eq!(framed.len(), 25_024);
        assert_eq!(&framed[..4], b"LSMK");

        let (decoded_mask, epoch, vsz, banned) = decode_lsmk_framed_bitmask(&framed).unwrap();
        assert_eq!(epoch, 77);
        assert_eq!(vsz, 128_000);
        assert_eq!(banned, 3);
        assert_eq!(decoded_mask.vocab_size(), 128_000);
        assert_eq!(decoded_mask.banned_count(), 3);
        assert!(!decoded_mask.is_allowed(0));
        assert!(!decoded_mask.is_allowed(42));
        assert!(decoded_mask.is_allowed(43));
        assert!(!decoded_mask.is_allowed(127_999));

        let branch = parse_mtp_branch_spec("run,(:0.85").unwrap();
        let tree = synthesize_grafted_tree(
            "pub fn ",
            false,
            &[],
            &[branch],
            DEFAULT_MIN_GRAFT_CONF_Q16,
            |_| {
                vec![CorpusChainInput {
                    pieces: vec!["id".to_string(), ")".to_string()],
                    token_ids: vec![101, 102],
                    score_q16: 52_000,
                }]
            },
        );
        let lsgf = encode_lsgf_binary_tree(&tree);
        assert_eq!(&lsgf[..4], b"LSGF");
        let restored = decode_lsgf_binary_tree(&lsgf).unwrap();
        assert_eq!(restored.nodes.len(), tree.nodes.len());
        assert_eq!(restored.causal_mask_lo, tree.causal_mask_lo);
        assert_eq!(restored.causal_mask_hi, tree.causal_mask_hi);
        assert_eq!(restored.override_bypassed, tree.override_bypassed);
        assert_eq!(restored.healed_graft_nodes, tree.healed_graft_nodes);
        for (a, b) in restored.nodes.iter().zip(tree.nodes.iter()) {
            assert_eq!(a.node_idx, b.node_idx);
            assert_eq!(a.parent_idx, b.parent_idx);
            assert_eq!(a.token_id, b.token_id);
            assert_eq!(a.piece, b.piece);
            assert_eq!(a.origin, b.origin);
            assert_eq!(a.score_q16, b.score_q16);
        }
    }

    #[test]
    fn mtp_binary_http_endpoints_enforce_auth_and_serve_lsmk_and_lsgf_e2e() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        let dir = crate::config::create_private_temp_dir(&std::env::temp_dir(), "mtp_bin_http")
            .expect("temp dir");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            dir.join("lib.rs"),
            "pub fn process_order(id: u64) -> bool { id > 0 }\n",
        )
        .unwrap();
        crate::mtp::record_quarantined_span(
            &dir,
            Some(&state_dir),
            "stale.rs",
            Some("legacy_fn"),
            &["legacy_bad_token".to_string()],
        );

        let mut cfg = crate::config::build_local_cli_config(Some(&dir), false).unwrap();
        cfg.state_dir = Some(state_dir);
        cfg.secret = "mtp-bin-secret".to_string();
        cfg.allow_static_bearer = true;

        let (tasks, _, _) = crate::tasks::TaskManager::new(None, false).unwrap();
        let state = Arc::new(crate::oauth::AppState {
            config: cfg,
            oauth: Mutex::new(crate::oauth::OAuthStore::default()),
            oauth_state_path: None,
            rate_limiter: Mutex::new(crate::oauth::AuthRateLimiter::default()),
            active_conns: AtomicUsize::new(0),
            tasks,
            mcp_hub: Arc::new(crate::mcp::McpSessionHub::default()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                let (stream, _) = listener.accept().unwrap();
                let _ = crate::handle_connection(stream, &st_srv);
            }
        });

        let send_raw = |raw_req: &[u8]| -> (String, Vec<u8>) {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(raw_req).unwrap();
            s.flush().unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            let sep = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP header separator")
                + 4;
            (
                String::from_utf8_lossy(&buf[..sep]).into_owned(),
                buf[sep..].to_vec(),
            )
        };

        // 1. Unauthenticated GET /mtp/bitmask.bin -> 401 Unauthorized
        let (h_unauth, _) = send_raw(
            b"GET /mtp/bitmask.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(h_unauth.contains("401 Unauthorized"), "{h_unauth}");

        // 2. Authenticated GET /mtp/bitmask.bin (framed LSMK = 25,024 bytes)
        let (h_framed, b_framed) = send_raw(
            b"GET /mtp/bitmask.bin?vocab_size=64000 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer mtp-bin-secret\r\nConnection: close\r\n\r\n",
        );
        assert!(h_framed.contains("200 OK"), "{h_framed}");
        assert!(
            h_framed
                .to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{h_framed}"
        );
        assert_eq!(b_framed.len(), 25_024);
        let (decoded_mask, _epoch, vsz, _banned) = decode_lsmk_framed_bitmask(&b_framed).unwrap();
        assert_eq!(vsz, 64_000);
        assert_eq!(decoded_mask.vocab_size(), 64_000);

        // 3. Authenticated GET /mtp/bitmask.bin?raw=1 (raw = 25,000 bytes)
        let (h_raw, b_raw) = send_raw(
            b"GET /mtp/bitmask.bin?raw=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer mtp-bin-secret\r\nConnection: close\r\n\r\n",
        );
        assert!(h_raw.contains("200 OK"), "{h_raw}");
        assert_eq!(b_raw.len(), 25_000);

        // 4. Authenticated POST /mtp/graft.bin -> LSGF binary grafted tree
        let body = br#"{"prefix":"pub fn ","mtp_branches":["process_order,(:0.90"]}"#;
        let req_post = format!(
            "POST /mtp/graft.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer mtp-bin-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut full_post = req_post.into_bytes();
        full_post.extend_from_slice(body);
        let (h_graft, b_graft) = send_raw(&full_post);
        assert!(h_graft.contains("200 OK"), "{h_graft}");
        let tree = decode_lsgf_binary_tree(&b_graft).unwrap();
        assert!(!tree.nodes.is_empty());
        assert!(
            tree.nodes.iter().any(|n| n.piece.contains("process_")),
            "expected corpus/MTP grafted pieces in {:?}",
            tree.nodes
        );
        assert!(tree.suffix_nodes + tree.healed_graft_nodes >= 1);

        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
