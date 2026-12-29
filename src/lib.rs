#![forbid(unsafe_code)]

//! SQL Server archive: the [`Database`] the archive capability's
//! `SqlArchive` keeps each retained item in an archive table with, as
//! `SqlArchive::<SqlServer>`.
//!
//! The store, the row, the SELECT and the receipt are the capability's
//! (`archive::sql`, ADR-0044); the SQL is T-SQL (`xmip-core-library-sql`)
//! — bracketed identifiers, `N'…'` literals, the bytes as the `0x…` binary
//! literal T-SQL itself writes, which a `varbinary` column stores as the
//! bytes and answers in the same form (a text column that kept the literal
//! verbatim answers it too, and either comes back as the bytes), and the
//! new row's id asked for through the OUTPUT clause. The connection is the
//! SQL Server transport technology's — TDS 7.4 with SQL Server
//! authentication. The table is the operator's to create; this is the
//! shape it is written for:
//!
//! ```sql
//! CREATE TABLE archive (
//!     id          bigint IDENTITY PRIMARY KEY,
//!     data_type   nvarchar(200) COLLATE Latin1_General_100_BIN2 NOT NULL,
//!     identifier  nvarchar(450) COLLATE Latin1_General_100_BIN2 NOT NULL,
//!     bytes       varbinary(max) NOT NULL,
//!     metadata    nvarchar(max) NOT NULL,
//!     archived_at datetimeoffset NOT NULL,
//!     UNIQUE (data_type, identifier)
//! );
//! ```
//!
//! The receipt is `mssql://<server>/<database>/<table>?id=<n>`.

use archive::ArchiveError;
use archive::sql::{Database, Row, Server};
use mssql::Client;
use sql::{Dialect, TSQL};
use transport::presenting::logged_in;
use transport::{Channel, Login, Presenting};

/// What SQL Server does its own way.
#[derive(Debug)]
pub struct SqlServer;

impl Database for SqlServer {
    const SCHEME: &'static str = "mssql";
    const DIALECT: Dialect = TSQL;
    type Connection = Client;
    type Identity = Option<Presenting>;

    fn connect(server: &Server, presenting: &Option<Presenting>) -> Result<Client, ArchiveError> {
        let login = Login::new(server.user.as_str(), "");
        let channel = Channel::protected_if(false);
        let login = logged_in(&login, presenting.as_ref(), &channel, "SQL Server")
            .map_err(ArchiveError::caused_by)?;
        Client::connect(&server.address, &server.database, &login, server.timeout)
            .map_err(ArchiveError::caused_by)
    }

    fn select(client: &mut Client, sql: &str) -> Result<Vec<Row>, ArchiveError> {
        Ok(client.query(sql).map_err(ArchiveError::caused_by)?.rows)
    }

    fn close(client: Client) -> Result<(), ArchiveError> {
        client.close().map_err(ArchiveError::caused_by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use archive::fixture::{item, secs};
    use archive::sql::{SqlArchive, insert_sql, item_from_row, select_sql};
    use archive::{ArchiveItem, ArchiveReceipt, ArchiveStore, metadata};
    use mssql::{Answer, Event, Session};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use transport::secured::Kept;
    use xcore::SecretKind;

    /// A far end that serves `connections` clients in turn: any INSERT is
    /// answered with id 41, any SELECT with the canned row for `held`, and
    /// every statement is reported back.
    fn far_end(held: &ArchiveItem, connections: usize) -> (String, JoinHandle<Vec<Event>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let row = [
            Some(held.data_type.clone()),
            Some(held.identifier.clone()),
            Some(TSQL.quote_bytes(&held.bytes)),
            Some(metadata::encode(&held.metadata)),
        ];
        let handle = std::thread::spawn(move || {
            let mut events = Vec::new();
            for _ in 0..connections {
                let Ok(session) = Session::accept(&listener, None, Some(secs(2))) else {
                    continue;
                };
                let canned = [
                    row[0].as_deref(),
                    row[1].as_deref(),
                    row[2].as_deref(),
                    row[3].as_deref(),
                ];
                let rows: [&[Option<&str>]; 1] = [&canned];
                let mut session = session
                    .with_table(&["data_type", "identifier", "bytes", "metadata"], &rows)
                    .answering(|sql| {
                        let insert = sql.starts_with("INSERT");
                        (insert || sql.starts_with("SELECT id ")).then(|| Answer::Rows {
                            columns: vec!["id".to_string()],
                            rows: insert
                                .then(|| vec![Some("41".to_string())])
                                .into_iter()
                                .collect(),
                        })
                    });
                while let Some(event) = session.next_event().expect("event") {
                    events.push(event);
                }
            }
            events
        });
        (address, handle)
    }

    fn quoted() -> ArchiveItem {
        ArchiveItem {
            data_type: "json".to_string(),
            identifier: "it's #1".to_string(),
            bytes: vec![0x7b, 0xff],
            metadata: vec![("source".to_string(), "system-test".to_string())],
        }
    }

    #[test]
    fn the_insert_names_the_five_columns_and_asks_for_the_id() {
        let sql = insert_sql::<SqlServer>("audit.archive", &quoted(), "2026-09-09T12:00:00Z");
        assert!(sql.starts_with(
            "INSERT INTO [audit].[archive] \
             (data_type, identifier, bytes, metadata, archived_at) OUTPUT INSERTED.id \
             VALUES (N'json', N'it''s #1', 0x7bff, "
        ));
        assert!(sql.ends_with("N'2026-09-09T12:00:00Z')"), "{sql}");
        assert_eq!(
            select_sql::<SqlServer>("Archive", 41),
            "SELECT data_type, identifier, bytes, metadata FROM [Archive] WHERE id = 41"
        );
    }

    #[test]
    fn a_row_in_the_bytes_form_is_the_item_again_and_text_is_refused() {
        let original = quoted();
        let hex = vec![
            Some("json".to_string()),
            Some("it's #1".to_string()),
            Some("0x7bff".to_string()),
            Some(metadata::encode(&original.metadata)),
        ];
        let restored = item_from_row::<SqlServer>(hex, "here").expect("row");
        assert_eq!(restored, original);
        let text = vec![
            Some("json".to_string()),
            Some("it's #1".to_string()),
            Some("plain".to_string()),
            Some(String::new()),
        ];
        let refused = item_from_row::<SqlServer>(text, "here").expect_err("not bytes");
        assert!(
            refused.message.contains("binary form"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn an_archived_item_is_one_insert_and_its_receipt_names_the_row() {
        let original = item("json#1");
        let (address, far_end) = far_end(&original, 1);
        let store = SqlArchive::<SqlServer>::new(address.clone(), "orders", "xmip")
            .with_table("audit.archive")
            .timing_out_after(secs(2));
        let receipt = store.archive(original).expect("archive");
        assert_eq!(
            receipt.location,
            format!("mssql://{address}/orders/audit.archive?id=41")
        );
        assert_eq!(receipt.checksum, None);
        let events = far_end.join().expect("thread");
        assert_eq!(
            events.len(),
            2,
            "looked for, inserted, then the client closed"
        );
        let Event::Executed(sql) = &events[1] else {
            panic!("an INSERT is answered by the closure: {:?}", events[1]);
        };
        assert!(sql.starts_with("INSERT INTO [audit].[archive] (data_type, identifier, "));
        assert!(sql.contains("OUTPUT INSERTED.id VALUES (N'json', N'json#1', "));
        assert!(sql.contains("0x7b226b657074223a747275657d, N'source\u{1f}system-test', N'20"));
        assert!(sql.ends_with("Z')"), "{sql}");
    }

    #[test]
    fn the_row_restores_the_item_over_a_second_connection() {
        let original = item("json#2");
        let (address, far_end) = far_end(&original, 2);
        let store =
            SqlArchive::<SqlServer>::new(address, "orders", "xmip").timing_out_after(secs(2));
        let receipt = store.archive(original.clone()).expect("archive");
        let restored = store.restore(&receipt).expect("restore");
        assert_eq!(restored, original, "the row read back is the item");
        let events = far_end.join().expect("thread");
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[2],
            Event::Selected(
                "SELECT data_type, identifier, bytes, metadata FROM [archive] WHERE id = 41"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_password_without_verified_tls_never_leaves_and_a_wrong_receipt_is_refused() {
        // Until its login runs over verified TLS (open problem 278), a store
        // given a password is refused before it connects.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("address").to_string();
        let kept = Arc::new(Kept::default());
        kept.set("archive", SecretKind::Password, &Kept::drawn());
        let store = SqlArchive::<SqlServer>::new(address, "orders", "xmip")
            .presenting(kept.presenting("archive"))
            .timing_out_after(secs(2));
        let refused = store.archive(item("json#3")).expect_err("no verified TLS");
        assert!(
            refused.message.contains("requires verified TLS"),
            "{refused}"
        );
        let reached = listener.accept().expect_err("nobody connected");
        assert_eq!(reached.kind(), std::io::ErrorKind::WouldBlock);
        for location in [
            "aws-s3://bucket/key",
            "mssql://host/orders/archive",
            "mssql://host/orders/archive?id=x",
            "mssql://host/orders?id=1",
        ] {
            let receipt = ArchiveReceipt {
                location: location.to_string(),
                checksum: None,
            };
            let failure = store.restore(&receipt).expect_err(location);
            assert!(failure.message.contains("is not mssql://"), "{failure}");
        }
    }
}
