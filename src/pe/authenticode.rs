// Reference:
//   https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode
//   https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx

// Authenticode works by omiting sections of the PE binary from the digest
// those sections are:
//   - checksum
//   - data directory entry for certtable
//   - certtable

use alloc::collections::VecDeque;
use core::ops::Range;
use log::debug;

use super::{PE, section_table::SectionTable};

static PADDING: [u8; 7] = [0; 7];

impl PE<'_> {
    /// Returns the various ranges of the binary that are relevant for signature.
    ///
    /// If the binary is malformed (e.g. a section or the headers extend past the end of the
    /// binary), the iteration stops early and the resulting digest will not match any signature.
    pub fn authenticode_ranges(&self) -> ExcludedSectionsIter<'_> {
        ExcludedSectionsIter {
            pe: self,
            state: IterState::default(),
            sections: VecDeque::default(),
        }
    }
}

/// [`ExcludedSections`] holds the various ranges of the binary that are expected to be
/// excluded from the authenticode computation.
#[derive(Debug, Clone, Default)]
pub(super) struct ExcludedSections {
    checksum: Range<usize>,
    datadir_entry_certtable: Range<usize>,
    certificate_table_size: usize,
    end_image_header: usize,
}

impl ExcludedSections {
    pub(super) fn new(
        checksum: Range<usize>,
        datadir_entry_certtable: Range<usize>,
        certificate_table_size: usize,
        end_image_header: usize,
    ) -> Self {
        Self {
            checksum,
            datadir_entry_certtable,
            certificate_table_size,
            end_image_header,
        }
    }
}

pub struct ExcludedSectionsIter<'s> {
    pe: &'s PE<'s>,
    state: IterState,
    sections: VecDeque<SectionTable>,
}

#[derive(Debug, PartialEq)]
enum IterState {
    Initial,
    ChecksumEnd(usize),
    CertificateTableEnd(usize),
    HeaderEnd {
        end_image_header: usize,
        sum_of_bytes_hashed: usize,
    },
    Sections {
        tail: usize,
        sum_of_bytes_hashed: usize,
    },
    Final {
        sum_of_bytes_hashed: usize,
    },
    Padding(usize),
    Done,
}

impl Default for IterState {
    fn default() -> Self {
        Self::Initial
    }
}

impl<'s> Iterator for ExcludedSectionsIter<'s> {
    type Item = &'s [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = &self.pe.bytes;

        if let Some(sections) = self.pe.authenticode_excluded_sections.as_ref() {
            loop {
                match self.state {
                    IterState::Initial => {
                        // 3. Hash the image header from its base to immediately before the start of the
                        //    checksum address, as specified in Optional Header Windows-Specific Fields.
                        let out = Some(&bytes[..sections.checksum.start]);
                        debug!("hashing {:#x} {:#x}", 0, sections.checksum.start);

                        // 4. Skip over the checksum, which is a 4-byte field.
                        debug_assert_eq!(sections.checksum.end - sections.checksum.start, 4);
                        self.state = IterState::ChecksumEnd(sections.checksum.end);

                        return out;
                    }
                    IterState::ChecksumEnd(checksum_end) => {
                        // 5. Hash everything from the end of the checksum field to immediately before the start
                        //    of the Certificate Table entry, as specified in Optional Header Data Directories.
                        // The Certificate Table entry offset is fixed by the optional header magic,
                        // but the binary may end before it (e.g. small `NumberOfRvaAndSizes`).
                        let Some(out) =
                            bytes.get(checksum_end..sections.datadir_entry_certtable.start)
                        else {
                            self.state = IterState::Done;
                            return None;
                        };
                        debug!(
                            "hashing {checksum_end:#x} {:#x}",
                            sections.datadir_entry_certtable.start
                        );

                        // 6. Get the Attribute Certificate Table address and size from the Certificate Table entry.
                        //    For details, see section 5.7 of the PE/COFF specification.
                        // 7. Exclude the Certificate Table entry from the calculation
                        self.state =
                            IterState::CertificateTableEnd(sections.datadir_entry_certtable.end);

                        return Some(out);
                    }
                    IterState::CertificateTableEnd(start) => {
                        // 7. Exclude the Certificate Table entry from the calculation and hash everything from
                        //    the end of the Certificate Table entry to the end of image header, including
                        //    Section Table (headers). The Certificate Table entry is 8 bytes long, as specified
                        //    in Optional Header Data Directories.
                        let end_image_header = sections.end_image_header;
                        // `SizeOfHeaders` comes from the file and is not validated: it may point past
                        // the end of the binary or before the end of the Certificate Table entry.
                        let Some(buf) = bytes.get(start..end_image_header) else {
                            self.state = IterState::Done;
                            return None;
                        };
                        debug!("hashing {start:#x} {:#x}", buf.len());

                        // 8. Create a counter called SUM_OF_BYTES_HASHED, which is not part of the signature.
                        //    Set this counter to the SizeOfHeaders field, as specified in
                        //    Optional Header Windows-Specific Field.
                        let sum_of_bytes_hashed = end_image_header;

                        self.state = IterState::HeaderEnd {
                            end_image_header,
                            sum_of_bytes_hashed,
                        };

                        return Some(buf);
                    }
                    IterState::HeaderEnd {
                        end_image_header,
                        sum_of_bytes_hashed,
                    } => {
                        // 9. Build a temporary table of pointers to all of the section headers in the
                        //    image. The NumberOfSections field of COFF File Header indicates how big
                        //    the table should be. Do not include any section headers in the table whose
                        //    SizeOfRawData field is zero.

                        // Implementation detail:
                        // We require allocation here because the section table has a variable size and
                        // needs to be sorted.
                        let mut sections: VecDeque<SectionTable> = self
                            .pe
                            .sections
                            .iter()
                            .filter(|section| section.size_of_raw_data != 0)
                            .cloned()
                            .collect();

                        // 10. Using the PointerToRawData field (offset 20) in the referenced SectionHeader
                        //     structure as a key, arrange the table's elements in ascending order. In
                        //     other words, sort the section headers in ascending order according to the
                        //     disk-file offset of the sections.
                        sections
                            .make_contiguous()
                            .sort_by_key(|section| section.pointer_to_raw_data);

                        self.sections = sections;

                        self.state = IterState::Sections {
                            tail: end_image_header,
                            sum_of_bytes_hashed,
                        };
                    }
                    IterState::Sections {
                        tail: _,
                        mut sum_of_bytes_hashed,
                    } => {
                        // 11. Walk through the sorted table, load the corresponding section into memory,
                        //     and hash the entire section. Use the SizeOfRawData field in the SectionHeader
                        //     structure to determine the amount of data to hash.
                        if let Some(section) = self.sections.pop_front() {
                            // `PointerToRawData` and `SizeOfRawData` are not validated against the
                            // size of the binary, stop instead of panicking on out-of-bounds sections.
                            let start = section.pointer_to_raw_data as usize;
                            let Some(buf) = start
                                .checked_add(section.size_of_raw_data as usize)
                                .and_then(|end| bytes.get(start..end))
                            else {
                                self.state = IterState::Done;
                                return None;
                            };
                            let end = start + buf.len();

                            // 12. Add the section’s SizeOfRawData value to SUM_OF_BYTES_HASHED.
                            sum_of_bytes_hashed = sum_of_bytes_hashed
                                .saturating_add(section.size_of_raw_data as usize);

                            debug!("hashing {start:#x} {:#x}", buf.len());

                            // 13. Repeat steps 11 and 12 for all of the sections in the sorted table.
                            self.state = IterState::Sections {
                                tail: end,
                                sum_of_bytes_hashed,
                            };

                            return Some(buf);
                        } else {
                            self.state = IterState::Final {
                                sum_of_bytes_hashed,
                            };
                        }
                    }
                    IterState::Final {
                        sum_of_bytes_hashed,
                    } => {
                        // 14. Create a value called FILE_SIZE, which is not part of the signature.
                        //     Set this value to the image’s file size, acquired from the underlying
                        //     file system. If FILE_SIZE is greater than SUM_OF_BYTES_HASHED, the
                        //     file contains extra data that must be added to the hash. This data
                        //     begins at the SUM_OF_BYTES_HASHED file offset, and its length is:
                        //       (File Size) - ((Size of AttributeCertificateTable) + SUM_OF_BYTES_HASHED)
                        //
                        // Note: The size of Attribute Certificate Table is specified in the second
                        //       ULONG value in the Certificate Table entry (32 bit: offset 132,
                        //       64 bit: offset 148) in Optional Header Data Directories.
                        let file_size = bytes.len();

                        // If FILE_SIZE is not a multiple of 8 bytes, the data added to the hash must
                        // be appended with zero padding of length (8 – (FILE_SIZE % 8)) bytes
                        let pad_size = (8 - file_size % 8) % 8;
                        self.state = IterState::Padding(pad_size);

                        // Overlapping sections can make SUM_OF_BYTES_HASHED plus the size of the
                        // Attribute Certificate Table exceed FILE_SIZE, there is no extra data then.
                        let extra_data_len = file_size
                            .checked_sub(sections.certificate_table_size)
                            .and_then(|len| len.checked_sub(sum_of_bytes_hashed));
                        if file_size > sum_of_bytes_hashed {
                            if let Some(len) = extra_data_len {
                                let extra_data_start = sum_of_bytes_hashed;

                                debug!("hashing {extra_data_start:#x} {len:#x}",);
                                let buf = &bytes[extra_data_start..extra_data_start + len];

                                return Some(buf);
                            }
                        }
                    }
                    IterState::Padding(pad_size) => {
                        self.state = IterState::Done;

                        if pad_size != 0 {
                            debug!("hashing {pad_size:#x}");

                            // NOTE (safety): pad size will be at most 7, and PADDING has a size of 7
                            //                pad_size is computed ~10 lines above.
                            debug_assert!(pad_size <= 7);
                            debug_assert_eq!(PADDING.len(), 7);

                            return Some(&PADDING[..pad_size]);
                        }
                    }
                    IterState::Done => return None,
                }
            }
        } else {
            loop {
                match self.state {
                    IterState::Initial => {
                        self.state = IterState::Done;
                        return Some(bytes);
                    }
                    IterState::Done => return None,
                    _ => {
                        self.state = IterState::Done;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::PE;

    static BINARY: &[u8] = include_bytes!("../../tests/bins/pe/well_formed_import.exe.bin");

    const SIZEOF_SECTION_TABLE: usize = 40;

    fn read_u16(bytes: &[u8], offset: usize) -> usize {
        u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize
    }

    fn read_u32(bytes: &[u8], offset: usize) -> usize {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
    }

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Returns the offsets of the optional header and of the section table.
    fn header_offsets(bytes: &[u8]) -> (usize, usize) {
        let pe_pointer = read_u32(bytes, 0x3c);
        let size_of_optional_header = read_u16(bytes, pe_pointer + 4 + 16);
        let optional_header = pe_pointer + 4 + 20;
        (optional_header, optional_header + size_of_optional_header)
    }

    /// Collects the authenticode ranges of every mutated binary that still parses.
    fn collect_ranges_of_mutations(mutate: impl Fn(&mut [u8], usize)) -> usize {
        let (_, section_table) = header_offsets(BINARY);
        let nsections = PE::parse(BINARY).unwrap().sections.len();
        let mut parsed = 0;
        for i in 0..nsections {
            let mut bytes = BINARY.to_vec();
            mutate(&mut bytes, section_table + i * SIZEOF_SECTION_TABLE);
            if let Ok(pe) = PE::parse(&bytes) {
                let _ = pe.authenticode_ranges().collect::<Vec<_>>();
                parsed += 1;
            }
        }
        parsed
    }

    #[test]
    fn authenticode_ranges_section_out_of_bounds() {
        let len = BINARY.len() as u32;
        let parsed = collect_ranges_of_mutations(|bytes, section| {
            // PointerToRawData after the end of the binary
            write_u32(bytes, section + 20, len + 0x1000);
        });
        assert!(parsed > 0);

        let parsed = collect_ranges_of_mutations(|bytes, section| {
            // SizeOfRawData larger than the binary
            write_u32(bytes, section + 16, 0x7fff_0000);
        });
        assert!(parsed > 0);

        let parsed = collect_ranges_of_mutations(|bytes, section| {
            // PointerToRawData + SizeOfRawData overflows a u32
            write_u32(bytes, section + 16, 0xffff_ff00);
            write_u32(bytes, section + 20, 0x200);
        });
        assert!(parsed > 0);
    }

    #[test]
    fn authenticode_ranges_section_overlapping_certificate_table() {
        let (optional_header, section_table) = header_offsets(BINARY);
        let mut bytes = BINARY.to_vec();
        assert_eq!(bytes.len() % 8, 0);

        // Append an attribute certificate table of 0x400 bytes.
        let certificate_table = bytes.len() as u32;
        let certificate_table_size = 0x400u32;
        bytes.extend_from_slice(&certificate_table_size.to_le_bytes());
        bytes.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
        bytes.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        bytes.resize(bytes.len() + certificate_table_size as usize - 8, 0);
        let certificate_datadir = match read_u16(&bytes, optional_header) {
            0x20b => optional_header + 144,
            _ => optional_header + 128,
        };
        write_u32(&mut bytes, certificate_datadir, certificate_table);
        write_u32(&mut bytes, certificate_datadir + 4, certificate_table_size);

        // Extend the last section into the attribute certificate table, so that
        // SUM_OF_BYTES_HASHED + the certificate table size exceeds the file size.
        let nsections = PE::parse(&bytes).unwrap().sections.len();
        let last_section = (0..nsections)
            .map(|i| section_table + i * SIZEOF_SECTION_TABLE)
            .max_by_key(|&section| read_u32(&bytes, section + 20))
            .unwrap();
        let size_of_raw_data = read_u32(&bytes, last_section + 16) as u32;
        assert_eq!(
            read_u32(&bytes, last_section + 20) as u32 + size_of_raw_data,
            certificate_table
        );
        write_u32(&mut bytes, last_section + 16, size_of_raw_data + 0x200);

        let pe = PE::parse(&bytes).unwrap();
        assert_eq!(pe.certificates.len(), 1);
        let _ = pe.authenticode_ranges().collect::<Vec<_>>();
    }

    #[test]
    fn authenticode_ranges_truncated_data_directories() {
        // No data directories and no sections, and the binary ends right after the optional
        // header, before the (absent) Certificate Table entry.
        let (optional_header, _) = header_offsets(BINARY);
        let pe_pointer = read_u32(BINARY, 0x3c);
        let (number_of_rva_and_sizes, size_of_optional_header) =
            match read_u16(BINARY, optional_header) {
                0x20b => (108, 112),
                _ => (92, 96),
            };
        let mut bytes = BINARY.to_vec();
        bytes[pe_pointer + 4 + 2..pe_pointer + 4 + 4].copy_from_slice(&0u16.to_le_bytes());
        bytes[pe_pointer + 4 + 16..pe_pointer + 4 + 18]
            .copy_from_slice(&(size_of_optional_header as u16).to_le_bytes());
        write_u32(&mut bytes, optional_header + number_of_rva_and_sizes, 0);
        bytes.truncate(optional_header + size_of_optional_header);

        let pe = PE::parse(&bytes).unwrap();
        let _ = pe.authenticode_ranges().collect::<Vec<_>>();
    }

    #[test]
    fn authenticode_ranges_invalid_size_of_headers() {
        let (optional_header, _) = header_offsets(BINARY);
        for size_of_headers in [0x80, BINARY.len() as u32 + 0x100] {
            let mut bytes = BINARY.to_vec();
            // SizeOfHeaders, same offset in PE32 and PE32+
            write_u32(&mut bytes, optional_header + 60, size_of_headers);
            let pe = PE::parse(&bytes).unwrap();
            let _ = pe.authenticode_ranges().collect::<Vec<_>>();
        }
    }
}
