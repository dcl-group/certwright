//! Tamper with one protected table at a time and with coordinated projections.
//! RFC 8555 §§7.4.2 and 9.1, RFC 8288 §3 and design §§8.2, 10.1 and 15.2.

use std::time::Duration;

use certwright::{
    CollectionCharge, CollectionSnapshot, ContentCoding, Formats, FramingPolicy, Link, LinkStatus,
    MediaType, Method, PathRecord, PathRecordFields, PathSnapshot, Purpose, Relation,
    RoutingPolicy, Target,
};

use crate::{
    pki::{chain, leaf, pem},
    records::version,
};

use super::{debits, fields, hash, scenario};

#[test]
fn the_whole_receipt_and_original_order_determine_the_exact_accepted_edges() {
    scenario(|case| {
        let s = case.snapshot;
        let mut primary = s.primary.unwrap();
        assert!(primary.head.link_count > primary.head.links.len());
        let original = primary.head.links;
        let mut links = original.to_vec();
        links.swap(0, 1);
        for bad in [&links[..], &original[..1], &original[1..], &[]] {
            primary.head.links = bad;
            case.reject(&PathSnapshot {
                primary: Some(primary),
                ..s
            });
        }
        let mut links = original.to_vec();
        links[0] = Link::from_stored(s.paths[0].url(), &[Relation::Alternate]).unwrap();
        primary.head.links = &links;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        let mut links = original.to_vec();
        links.push(links[0].clone());
        primary.head.links = &links;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });

        let mut primary = s.primary.unwrap();
        primary.head.link_status = LinkStatus::Invalid;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        primary = s.primary.unwrap();
        primary.head.resource_count = primary.head.links.len() - 1;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        primary = s.primary.unwrap();
        primary.formats = Formats::LocalPebble;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        primary = s.primary.unwrap();
        primary.budget = super::grant(case.peer, 6, 32_768, 13);
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        primary = s.primary.unwrap();
        primary.head.link_count = 33;
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        primary = s.primary.unwrap();
        primary.edges = &primary.edges[..1];
        case.reject(&PathSnapshot {
            primary: Some(primary),
            ..s
        });
        let mut paths = s.paths.to_vec();
        paths.swap(0, 1);
        case.reject(&PathSnapshot { paths: &paths, ..s });
        let mut paths = s.paths.to_vec();
        paths[6] = paths[2].clone();
        case.reject(&PathSnapshot { paths: &paths, ..s });
    });
}

#[test]
fn a_consistent_cross_branch_cycle_or_premature_source_cannot_join_the_graph() {
    scenario(|case| {
        let s = case.snapshot;
        // The last source advertised the left branch, but the left branch already
        // reached it. Even a matching edge ID and an actual receipt cannot close that cycle.
        let mut rows = s.alternates.to_vec();
        let other = &s.paths[6];
        let path = PathRecord::new(
            version(109, 1),
            case.parent,
            PathRecordFields {
                url: s.paths[0].url(),
                ..fields(other)
            },
            &case.peer.routes,
            case.limits(),
        )
        .unwrap();
        let ids = [other.version(), path.version(), s.paths[7].version()];
        rows[2].receipt.edges = &ids;
        let mut paths = s.paths.to_vec();
        paths.insert(7, path);
        case.reject(&PathSnapshot {
            alternates: &rows,
            paths: &paths,
            ..s
        });

        // Move the shared destination ahead of the only source which had advertised it
        // by then. Move the edges with their source to preserve all local receipt joins.
        let mut rows = s.alternates.to_vec();
        rows.swap(0, 1);
        let mut paths = s.paths.to_vec();
        paths[2..6].rotate_left(2);
        case.reject(&PathSnapshot {
            alternates: &rows,
            paths: &paths,
            ..s
        });
    });
}

#[test]
fn each_fetch_requires_one_exact_artifact_blob_and_independent_media_receipt() {
    scenario(|case| {
        let s = case.snapshot;
        let saved = case.round_trip(&s);
        let first = s.alternates[0];
        let mut bytes = first.body.1.to_vec();
        *bytes.last_mut().unwrap() = b'\r';
        for change in 0..21 {
            let mut rows = s.alternates.to_vec();
            let wrong = rows[1];
            let row = &mut rows[0];
            match change {
                0 => row.body.1 = &[],
                1 => row.body.1 = &bytes,
                2 => row.body.0 = version(132, 7),
                3 => row.artifact.fetch = row.receipt.advertised_by.unwrap(),
                4 => row.artifact.media_type = "application/pem-certificate-chain; charset=utf-8",
                5 => row.artifact.version = version(122, 5),
                6 => row.artifact.target = wrong.artifact.target,
                7 => row.receipt.head.target = wrong.receipt.head.target,
                8 => row.receipt.leaf_digest = hash(b"another leaf"),
                9 => row.receipt.head.media_type = MediaType::PebblePemChain,
                10 => row.receipt.head.status = 202,
                11 => row.receipt.head.coding = ContentCoding::Invalid,
                12 => {
                    row.receipt.head.observed_at =
                        case.now.checked_add(Duration::from_secs(1)).unwrap();
                }
                13 => row.receipt.advertised_by = Some(wrong.artifact.fetch),
                14 => row.artifact.certificate = version(95, 3),
                15 => row.artifact.digest = wrong.artifact.digest,
                16 => row.receipt.original.body = wrong.artifact.body,
                17 => row.receipt.original.version = version(122, 3),
                18 => row.receipt.original.certificate = version(95, 3),
                19 => row.artifact = wrong.artifact,
                20 => row.receipt = wrong.receipt,
                _ => panic!("test case"),
            }
            case.reject(&PathSnapshot {
                alternates: &rows,
                ..s
            });
        }
        // Identical byte strings are still different commits with distinct body revisions.
        let mut rows = s.alternates.to_vec();
        assert!(rows[1].body.1 == rows[2].body.1);
        rows[1].body = rows[2].body;
        case.reject(&PathSnapshot {
            alternates: &rows,
            ..s
        });
        case.reject(&PathSnapshot {
            alternates: &s.alternates[..2],
            ..s
        });
        case.reject(&PathSnapshot { primary: None, ..s });
        assert_eq!(saved.attempts_used(), 6);
        assert!(saved.primary().unwrap().artifact().acceptance.is_some());
        assert_eq!(saved.spent_bytes(), case.round_trip(&s).spent_bytes());
    });
}

#[test]
fn even_consistent_digest_size_charge_and_receipt_rewrites_cannot_change_the_leaf() {
    scenario(|case| {
        let s = case.snapshot;
        let other = chain(&leaf());
        let alternate = pem(&other[0]);
        for bytes in [alternate.as_bytes(), b"broken ordinary representation\n"] {
            let mut rows = s.alternates.to_vec();
            let row = &mut rows[2];
            row.body.1 = bytes;
            row.artifact.digest = hash(bytes);
            row.artifact.size = bytes.len();
            row.receipt.original = row.artifact;
            row.receipt.leaf_digest = hash(&other[0]);
            let mut attempts = s.attempts.to_vec();
            let index = attempts
                .iter()
                .position(|attempt| attempt.id == row.artifact.fetch)
                .unwrap();
            attempts[index].alternate.as_mut().unwrap().digest = hash(bytes);
            let mut dispatches = s.collection.attempts.to_vec();
            dispatches[index].charge = CollectionCharge::Settled(bytes.len());
            case.reject(&PathSnapshot {
                collection: CollectionSnapshot {
                    attempts: &dispatches,
                    debits: &debits(&dispatches),
                    ..s.collection
                },
                attempts: &attempts,
                alternates: &rows,
                ..s
            });
        }
    });
}

#[test]
fn every_selected_path_including_a_failed_visit_is_joined_to_its_original_grant() {
    scenario(|case| {
        let s = case.snapshot;
        let failed = s
            .attempts
            .iter()
            .position(|row| row.selection.is_some() && row.alternate.is_none())
            .unwrap();
        for change in 0..7 {
            let mut attempts = s.attempts.to_vec();
            let via = attempts[failed].selection.as_mut().unwrap();
            match change {
                0 => via.primary = via.source,
                1 => via.source = via.primary,
                2 => via.source_digest = hash(b"stale source"),
                3 => via.url = s.paths[5].url(),
                4 => via.path = version(104, 6),
                5 => via.relations = &[Relation::Alternate, Relation::Up],
                6 => attempts[failed].selection = None,
                _ => panic!("test case"),
            }
            case.reject(&PathSnapshot {
                attempts: &attempts,
                ..s
            });
        }
        let mut dispatches = s.collection.attempts.to_vec();
        dispatches[failed].target = s.paths[5].url();
        case.reject(&PathSnapshot {
            collection: CollectionSnapshot {
                attempts: &dispatches,
                debits: &debits(&dispatches),
                ..s.collection
            },
            ..s
        });
        let mut operations = s.operations.to_vec();
        let op = operations
            .iter_mut()
            .find(|op| op.binding.operation == s.collection.attempts[failed].operation)
            .unwrap();
        op.path = Some(&s.paths[5]);
        case.reject(&PathSnapshot {
            operations: &operations,
            ..s
        });

        for index in 0..s.operations.len() {
            let mut operations = s.operations.to_vec();
            operations[index].formats = Formats::LocalPebble;
            case.reject(&PathSnapshot {
                operations: &operations,
                ..s
            });
            operations[index] = s.operations[index];
            operations[index].budget = super::grant(case.peer, 6, 32_767, 12);
            case.reject(&PathSnapshot {
                operations: &operations,
                ..s
            });
            operations.remove(index);
            case.reject(&PathSnapshot {
                operations: &operations,
                ..s
            });
        }
        let mut operations = s.operations.to_vec();
        operations.swap(0, 1);
        case.reject(&PathSnapshot {
            operations: &operations,
            ..s
        });
        let mut attempts = s.attempts.to_vec();
        attempts[failed].alternate = attempts.iter().find_map(|row| row.alternate);
        case.reject(&PathSnapshot {
            attempts: &attempts,
            ..s
        });
    });
}

#[test]
fn missing_reversed_or_duplicate_attempt_debit_and_fetch_joins_are_rejected() {
    scenario(|case| {
        let s = case.snapshot;
        for index in 0..s.attempts.len() {
            let mut extensions = s.attempts.to_vec();
            extensions.remove(index);
            case.reject(&PathSnapshot {
                attempts: &extensions,
                ..s
            });
            let mut dispatches = s.collection.attempts.to_vec();
            dispatches.remove(index);
            case.reject(&PathSnapshot {
                collection: CollectionSnapshot {
                    attempts: &dispatches,
                    ..s.collection
                },
                ..s
            });
            let mut charges = s.collection.debits.to_vec();
            charges.remove(index);
            case.reject(&PathSnapshot {
                collection: CollectionSnapshot {
                    debits: &charges,
                    ..s.collection
                },
                ..s
            });
            let mut dispatches = s.collection.attempts.to_vec();
            let mut extensions = s.attempts.to_vec();
            if extensions[index].alternate.is_some() {
                extensions[index].alternate = None;
                case.reject(&PathSnapshot {
                    attempts: &extensions,
                    ..s
                });
                extensions[index] = s.attempts[index];
                extensions[index].alternate.as_mut().unwrap().artifact = version(199, 1);
                case.reject(&PathSnapshot {
                    attempts: &extensions,
                    ..s
                });
            }
            dispatches[index].method = if dispatches[index].method == Method::Post {
                Method::Head
            } else {
                Method::Post
            };
            case.reject(&PathSnapshot {
                collection: CollectionSnapshot {
                    attempts: &dispatches,
                    ..s.collection
                },
                ..s
            });
        }
        let mut attempts = s.attempts.to_vec();
        attempts.swap(1, 2);
        case.reject(&PathSnapshot {
            attempts: &attempts,
            ..s
        });
        let mut charges = s.collection.debits.to_vec();
        charges[1] = charges[2];
        case.reject(&PathSnapshot {
            collection: CollectionSnapshot {
                debits: &charges,
                ..s.collection
            },
            ..s
        });
    });
}

#[test]
fn the_active_route_and_link_limits_cover_every_source_including_inert_links() {
    scenario(|case| {
        let s = case.snapshot;
        let primary = s.primary.unwrap();
        let lower = case
            .limits()
            .clone()
            .with_links(primary.head.link_count - 1)
            .unwrap();
        let original = case.round_trip(&s).encode().unwrap();
        assert!(case.project(&s, &lower).is_err());
        assert!(case.decode(original.as_bytes(), &s, &lower).is_err());
        let routes = case
            .peer
            .routes
            .clone()
            .with_required_framing(FramingPolicy::RawHttp1);
        if primary.head.framing != FramingPolicy::RawHttp1 {
            assert!(
                certwright::CollectionRecord::decode_with_paths(
                    original.as_bytes(),
                    case.version,
                    case.parent,
                    &s,
                    &routes,
                    case.limits(),
                    &certwright::AwsLcCrypto
                )
                .is_err()
            );
        }
        let denied = Target::parse("https://denied.invalid/chain", case.limits()).unwrap();
        let mut links = primary.head.links.to_vec();
        links.push(Link::from_stored(&denied, &[Relation::OptionalAlternate]).unwrap());
        let mut updated = primary;
        updated.head.links = &links;
        updated.head.resource_count = links.len();
        let changed = PathSnapshot {
            primary: Some(updated),
            ..s
        };
        case.reject(&changed);
        let foreign = RoutingPolicy::new(case.peer.client.scope().clone())
            .with_origin(Purpose::Download, &denied)
            .unwrap();
        assert!(
            foreign
                .authorize(Purpose::Download, &denied, case.limits())
                .is_ok()
        );
        let routes = case
            .peer
            .routes
            .clone()
            .with_origin(Purpose::Download, &denied)
            .unwrap();
        certwright::CollectionRecord::decode_with_paths(
            original.as_bytes(),
            case.version,
            case.parent,
            &changed,
            &routes,
            case.limits(),
            &certwright::AwsLcCrypto,
        )
        .unwrap();
    });
}

// A later caller decision repins the artifact and the fetch reference together.
// No verification status can be inferred from the matching leaf or another branch.
#[test]
fn independent_acceptance_changes_require_new_artifact_and_reverse_revisions() {
    scenario(|case| {
        let s = case.snapshot;
        let original = case.round_trip(&s);
        let mut rows = s.alternates.to_vec();
        let mut attempts = s.attempts.to_vec();
        let accepted = version(173, 2);
        let row = &mut rows[0].artifact;
        let index = attempts
            .iter()
            .position(|attempt| attempt.id == row.fetch)
            .unwrap();
        assert_eq!(row.acceptance, None);
        row.acceptance = Some(accepted);
        case.reject(&PathSnapshot {
            alternates: &rows,
            ..s
        });
        rows[0].artifact.version = version(122, 5);
        case.reject(&PathSnapshot {
            alternates: &rows,
            ..s
        });
        attempts[index].alternate.as_mut().unwrap().artifact = rows[0].artifact.version;
        let changed = PathSnapshot {
            alternates: &rows,
            attempts: &attempts,
            ..s
        };
        let latest = case.round_trip(&changed);
        assert!(
            case.decode(
                original.encode().unwrap().as_bytes(),
                &changed,
                case.limits()
            )
            .is_err()
        );
        assert_eq!(original.alternates()[0].artifact().acceptance, None);
        assert_eq!(latest.alternates()[0].artifact().acceptance, Some(accepted));
        assert_eq!(
            latest.alternates()[1].artifact().acceptance,
            Some(version(142, 1))
        );
        assert_eq!(latest.alternates()[2].artifact().acceptance, None);
        assert_eq!(latest.spent_bytes(), original.spent_bytes());
        assert!(latest.alternates()[0].pem() == original.alternates()[0].pem());
        rows[0].artifact.acceptance = Some(rows[2].artifact.body);
        case.reject(&PathSnapshot {
            alternates: &rows,
            attempts: &attempts,
            ..s
        });

        let mut rows = s.alternates.to_vec();
        let mut attempts = s.attempts.to_vec();
        let row = &mut rows[1].artifact;
        let index = attempts
            .iter()
            .position(|attempt| attempt.id == row.fetch)
            .unwrap();
        row.version = version(123, 5);
        row.acceptance = Some(version(142, 0));
        attempts[index].alternate.as_mut().unwrap().artifact = row.version;
        case.reject(&PathSnapshot {
            alternates: &rows,
            attempts: &attempts,
            ..s
        });
    });
}

#[test]
fn matching_record_ids_cannot_hide_a_different_certificate_observation() {
    scenario(|case| {
        let s = case.snapshot;
        let routes = &case.peer.routes;
        let limits = case.limits();
        let other = certwright::CertificateRecord::new(
            case.parent.version(),
            &case.peer.project(case.order),
            case.parent.url(),
            case.parent.issuance(),
            case.now.checked_add(Duration::from_secs(1)).unwrap(),
            routes,
            limits,
        )
        .unwrap();
        let mut paths = s.paths.to_vec();
        paths[5] = PathRecord::new(
            paths[5].version(),
            &other,
            fields(&s.paths[5]),
            routes,
            limits,
        )
        .unwrap();
        case.reject(&PathSnapshot { paths: &paths, ..s });
        let mut operations = s.operations.to_vec();
        let different = PathRecord::new(
            s.paths[0].version(),
            &other,
            fields(&s.paths[0]),
            routes,
            limits,
        )
        .unwrap();
        let selected = operations
            .iter_mut()
            .find(|op| {
                op.path
                    .is_some_and(|path| path.version() == different.version())
            })
            .unwrap();
        selected.path = Some(&different);
        case.reject(&PathSnapshot {
            operations: &operations,
            ..s
        });
    });
}
