//! A model plus the ground truth the planner doesn't see: the content of
//! every allocation block, and what kind of census evidence each allocation
//! has. Test code addresses everything in blocks.

use clarified::plan::{
    AllocId, Allocation, Census, CensusRef, Compat, EqualRun, Extent, ExtentKind, File, FileId,
    FilePos, Model, Pairing, Role,
};

/// The block size of [`World::default`].
pub const B: u64 = 4096;

/// Content of a block: a value (0 = zeros) and its length in bytes, which is
/// short only for a file's partial last block.
pub type Content = (u32, u64);

/// The census evidence an allocation gets, regenerated from the extents
/// whenever the model is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Lists exactly the extents.
    Complete,
    /// Lists the extents and an outside reference.
    Outside,
    /// Lists the extents and one that doesn't exist.
    Stale,
    Unknown,
    Unidentified,
    /// Unprivileged assertion.
    Asserted,
}

#[derive(Clone, Debug)]
pub struct World {
    /// Census fields are placeholders; [`World::model`] fills them in.
    pub model: Model,
    pub census: Vec<Kind>,
    /// Per allocation, the value of each block. Holes and prealloc read as 0.
    pub content: Vec<Vec<u32>>,
}

impl Default for World {
    fn default() -> Self {
        World::with_block_size(B)
    }
}

/// An extent in blocks: (file block, length, kind, allocation, allocation
/// block).
pub type Ext = (u64, u64, ExtentKind, AllocId, u64);

pub fn data(at: u64, len: u64, alloc: AllocId, alloc_at: u64) -> Ext {
    (at, len, ExtentKind::Data, alloc, alloc_at)
}

pub fn prealloc(at: u64, len: u64, alloc: AllocId, alloc_at: u64) -> Ext {
    (at, len, ExtentKind::Prealloc, alloc, alloc_at)
}

pub fn owner(uid: u32) -> Compat {
    Compat {
        owner: Some(uid),
        nodatasum: false,
    }
}

impl World {
    pub fn with_block_size(bs: u64) -> World {
        World {
            model: Model {
                block_size: bs,
                node_size: 4 * B,
                ..Model::default()
            },
            census: Vec::new(),
            content: Vec::new(),
        }
    }

    pub fn bs(&self) -> u64 {
        self.model.block_size
    }

    /// The model, with census evidence for the current extents.
    pub fn model(&self) -> Model {
        let mut m = self.model.clone();
        let mut listed: Vec<Vec<CensusRef>> = vec![Vec::new(); m.allocations.len()];
        for (f, file) in self.model.files.iter().enumerate() {
            for e in &file.extents {
                listed[e.alloc.0].push(CensusRef::File {
                    file: FileId(f),
                    offset: e.offset,
                });
            }
        }
        for ((alloc, kind), mut listed) in m.allocations.iter_mut().zip(&self.census).zip(listed) {
            alloc.census = match kind {
                Kind::Complete => Census::Listed(listed),
                Kind::Outside => {
                    listed.push(CensusRef::Outside);
                    Census::Listed(listed)
                }
                Kind::Stale => {
                    listed.push(CensusRef::File {
                        file: FileId(0),
                        offset: u64::MAX,
                    });
                    Census::Listed(listed)
                }
                Kind::Unknown => Census::Unknown,
                Kind::Unidentified => Census::Unidentified,
                Kind::Asserted => Census::AssertedUnshared,
            };
        }
        m
    }

    /// Whether allocation `x`'s census, as the planner would see it in
    /// `maps`, accounts for exactly its references.
    pub fn complete(&self, x: usize, maps: &[Vec<Block>]) -> bool {
        match self.census[x] {
            Kind::Complete => true,
            Kind::Outside | Kind::Stale | Kind::Unknown | Kind::Unidentified => false,
            Kind::Asserted => {
                let holders = maps
                    .iter()
                    .filter(|m| m.iter().any(|b| alloc_of(*b) == Some(x)));
                holders.count() <= 1
            }
        }
    }

    pub fn alloc(&mut self, content: &[u32], disk_bytes: Option<u64>, kind: Kind) -> AllocId {
        self.model.allocations.push(Allocation {
            disk_bytes,
            census: Census::Unknown,
        });
        self.census.push(kind);
        self.content.push(content.to_vec());
        AllocId(self.model.allocations.len() - 1)
    }

    /// An uncompressed allocation with a complete census.
    pub fn plain(&mut self, content: &[u32]) -> AllocId {
        let disk = content.len() as u64 * self.bs();
        self.alloc(content, Some(disk), Kind::Complete)
    }

    pub fn file(&mut self, size: u64, role: Role, compat: Compat, extents: &[Ext]) -> FileId {
        let bs = self.bs();
        let extents = extents
            .iter()
            .map(|&(at, len, kind, alloc, alloc_at)| Extent {
                offset: at * bs,
                len: len * bs,
                kind,
                alloc,
                alloc_offset: alloc_at * bs,
            })
            .collect();
        self.model.files.push(File {
            size,
            role,
            compat,
            // No two are the same file in different snapshots, unless a test
            // says so.
            inode: 257 + self.model.files.len() as u64,
            extents,
        });
        FileId(self.model.files.len() - 1)
    }

    /// A destination-capable file of `blocks` full blocks, owner 0.
    pub fn rw(&mut self, blocks: u64, extents: &[Ext]) -> FileId {
        self.file(blocks * self.bs(), Role::Both, owner(0), extents)
    }

    /// Byte length of `n` blocks from each start, stopping at EOF; they must
    /// agree.
    fn run_len(&self, starts: &[(FileId, u64)], n: u64) -> u64 {
        let lens: Vec<u64> = starts
            .iter()
            .map(|&(f, at)| self.byte_len(f, at, n))
            .collect();
        assert!(
            lens.windows(2).all(|w| w[0] == w[1]),
            "run ends in mismatched blocks"
        );
        lens[0]
    }

    /// An equal run of `n` blocks from each start.
    pub fn run(&mut self, starts: &[(FileId, u64)], n: u64) {
        let len = self.run_len(starts, n);
        let bs = self.bs();
        let members = starts
            .iter()
            .map(|&(file, at)| FilePos {
                file,
                offset: at * bs,
            })
            .collect();
        self.model.equal.push(EqualRun { members, len });
    }

    pub fn equal(&mut self, a: FileId, a_at: u64, b: FileId, b_at: u64, n: u64) {
        self.run(&[(a, a_at), (b, b_at)], n);
    }

    /// Whole files are equal.
    pub fn class(&mut self, files: &[FileId]) {
        let n = self.eof_blocks(files[0]);
        let starts: Vec<_> = files.iter().map(|&f| (f, 0)).collect();
        self.run(&starts, n);
    }

    pub fn whole(&mut self, a: FileId, b: FileId) {
        self.class(&[a, b]);
    }

    pub fn pairing(&self, a: FileId, a_at: u64, b: FileId, b_at: u64, n: u64) -> Pairing {
        let len = self.run_len(&[(a, a_at), (b, b_at)], n);
        let bs = self.bs();
        Pairing {
            a,
            a_offset: a_at * bs,
            b,
            b_offset: b_at * bs,
            len,
        }
    }

    pub fn reject(&mut self, a: FileId, a_at: u64, b: FileId, b_at: u64, n: u64) {
        let p = self.pairing(a, a_at, b, b_at, n);
        self.model.rejected.push(p);
    }

    pub fn eof_blocks(&self, f: FileId) -> u64 {
        self.model.files[f.0].size.div_ceil(self.bs())
    }

    fn byte_len(&self, f: FileId, at: u64, n: u64) -> u64 {
        let bs = self.bs();
        ((at + n) * bs).min(self.model.files[f.0].size) - at * bs
    }

    /// The content of block `i` of file `f`, given its block map.
    pub fn content_at(&self, f: usize, blocks: &[Block], i: u64) -> Content {
        let value = match blocks[i as usize] {
            Block::Data(a, o) => self.content[a][o as usize],
            Block::Hole | Block::Prealloc(..) => 0,
        };
        let size = self.model.files[f].size;
        (value, self.bs().min(size - i * self.bs()))
    }

    /// This world with layouts replaced by `maps`, one extent per block run
    /// that continues in one allocation.
    pub fn with_maps(&self, maps: &[Vec<Block>]) -> World {
        let bs = self.bs();
        let mut out = self.clone();
        for (f, map) in out.model.files.iter_mut().zip(maps) {
            f.extents.clear();
            for (i, &b) in map.iter().enumerate() {
                let (kind, alloc, off) = match b {
                    Block::Hole => continue,
                    Block::Data(a, o) => (ExtentKind::Data, a, o),
                    Block::Prealloc(a, o) => (ExtentKind::Prealloc, a, o),
                };
                let at = i as u64 * bs;
                if let Some(last) = f.extents.last_mut()
                    && last.offset + last.len == at
                    && last.kind == kind
                    && last.alloc.0 == alloc
                    && last.alloc_offset + last.len == off * bs
                {
                    last.len += bs;
                    continue;
                }
                f.extents.push(Extent {
                    offset: at,
                    len: bs,
                    kind,
                    alloc: AllocId(alloc),
                    alloc_offset: off * bs,
                });
            }
        }
        out
    }
}

/// What one file block references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Hole,
    Data(usize, u64),
    Prealloc(usize, u64),
}

pub fn alloc_of(b: Block) -> Option<usize> {
    match b {
        Block::Data(a, _) | Block::Prealloc(a, _) => Some(a),
        Block::Hole => None,
    }
}

/// Per file, what each block references, through EOF and past it as far as
/// extents go.
pub fn block_maps(model: &Model) -> Vec<Vec<Block>> {
    let bs = model.block_size;
    model
        .files
        .iter()
        .map(|f| {
            let ext_end = f
                .extents
                .iter()
                .map(|e| (e.offset + e.len) / bs)
                .max()
                .unwrap_or(0);
            let mut map = vec![Block::Hole; f.size.div_ceil(bs).max(ext_end) as usize];
            for e in &f.extents {
                for k in 0..e.len / bs {
                    let (i, o) = (e.offset / bs + k, e.alloc_offset / bs + k);
                    assert_eq!(
                        map[i as usize],
                        Block::Hole,
                        "overlapping extents in test model"
                    );
                    map[i as usize] = match e.kind {
                        ExtentKind::Data => Block::Data(e.alloc.0, o),
                        ExtentKind::Prealloc => Block::Prealloc(e.alloc.0, o),
                    };
                }
            }
            map
        })
        .collect()
}
