//! SeaORM entities for Klavidor Agent Access tables.

use crate::convert::{corrupt, from_i64, to_i64};
use kemlock_app::ports::StoreError;
use kemlock_domain::ApproverId;
use kemlock_domain::agents::{ApproverKeyBox, KEY_BOX_LEN, MAX_APPROVERS};

pub(crate) fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], StoreError> {
    bytes.try_into().map_err(|_| corrupt(what))
}

pub(crate) fn encode_key_boxes(boxes: &[ApproverKeyBox]) -> Result<Vec<u8>, StoreError> {
    let count = u16::try_from(boxes.len()).map_err(|_| corrupt("key box count"))?;
    let mut out = Vec::with_capacity(2 + boxes.len() * (16 + KEY_BOX_LEN));
    out.extend_from_slice(&count.to_be_bytes());
    for kb in boxes {
        out.extend_from_slice(kb.approver_id.as_bytes());
        out.extend_from_slice(&kb.key_box);
    }
    Ok(out)
}

pub(crate) fn find_key_box(
    bytes: &[u8],
    approver_id: ApproverId,
) -> Result<Option<Vec<u8>>, StoreError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() < 2 {
        return Err(corrupt("key boxes"));
    }
    let count = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if count > MAX_APPROVERS {
        return Err(corrupt("key boxes count"));
    }
    let entry_len = 16 + KEY_BOX_LEN;
    if bytes.len() != 2 + count * entry_len {
        return Err(corrupt("key boxes len"));
    }
    let target = approver_id.as_bytes();
    let mut offset = 2;
    for _ in 0..count {
        if &bytes[offset..offset + 16] == target {
            return Ok(Some(bytes[offset + 16..offset + entry_len].to_vec()));
        }
        offset += entry_len;
    }
    Ok(None)
}

pub(crate) fn u64_to_i64(v: u64, what: &str) -> Result<i64, StoreError> {
    to_i64(v, what).map_err(|_| corrupt(what))
}

pub(crate) fn i64_to_u64(v: i64, what: &str) -> Result<u64, StoreError> {
    from_i64(v, what).map_err(|_| corrupt(what))
}

pub(crate) mod accounts {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_accounts")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub user_id: Uuid,
        pub enabled: bool,
        pub current_approver_epoch: i64,
        pub approver_set_hash: Vec<u8>,
        pub approver_set_signed: Vec<u8>,
        pub updated_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod approvers {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_approvers")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub user_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub approver_id: Uuid,
        pub device_id: Uuid,
        pub sig_suite: i16,
        pub approver_sig_pk: Vec<u8>,
        pub active: bool,
        pub enrolled_at: TimeDateTimeWithTimeZone,
        pub dpop_jkt: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod runners {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_runners")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub runner_id: Uuid,
        pub user_id: Uuid,
        pub dpop_jkt: String,
        pub access_token_hash: Vec<u8>,
        pub refresh_token_hash: Vec<u8>,
        pub access_expires_at: TimeDateTimeWithTimeZone,
        pub revoked: bool,
        pub created_at: TimeDateTimeWithTimeZone,
        pub revoked_at: Option<TimeDateTimeWithTimeZone>,
        pub prev_refresh_hash: Option<Vec<u8>>,
        pub refresh_salt: Option<Vec<u8>>,
        pub refresh_rotated_at: Option<TimeDateTimeWithTimeZone>,
        /// SHA3-256 of the runner's second public key, once a refresh proved one.
        pub pq_key_hash: Option<Vec<u8>>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod enroll_slots {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_enroll_slots")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub enroll_id: Vec<u8>,
        pub user_id: Uuid,
        pub candidate_device_id: Uuid,
        pub candidate_approver_id: Uuid,
        pub entry_bytes: Vec<u8>,
        pub sig: Vec<u8>,
        pub mac: Vec<u8>,
        pub created_at: TimeDateTimeWithTimeZone,
        pub expires_at: TimeDateTimeWithTimeZone,
        pub dpop_jkt: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod pairing_slots {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_pairing_slots")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub pairing_id: Vec<u8>,
        pub user_id: Uuid,
        pub enrolling_approver_id: Uuid,
        pub poll_verifier: Vec<u8>,
        pub phone_init_body: Vec<u8>,
        pub phone_sig: Vec<u8>,
        pub phone_mac: Vec<u8>,
        pub runner_commit_body: Option<Vec<u8>>,
        pub runner_sig: Option<Vec<u8>>,
        pub runner_mac: Option<Vec<u8>>,
        pub runner_id: Option<Uuid>,
        pub runner_dpop_jkt: Option<String>,
        pub activated: bool,
        pub staged_access_token: Option<Vec<u8>>,
        pub staged_refresh_token: Option<Vec<u8>>,
        pub staged_expires_in: Option<i64>,
        pub created_at: TimeDateTimeWithTimeZone,
        pub expires_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod sas_slots {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_sas_slots")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub sas_id: Vec<u8>,
        pub poll_verifier: Vec<u8>,
        pub user_id: Option<Uuid>,
        pub enrolling_approver_id: Option<Uuid>,
        pub c_phone: Option<Vec<u8>>,
        pub c_phone_locked: bool,
        pub runner_commit_body: Option<Vec<u8>>,
        pub runner_sig: Option<Vec<u8>>,
        pub r_runner: Option<Vec<u8>>,
        pub runner_id: Option<Uuid>,
        pub runner_dpop_jkt: Option<String>,
        pub phone_init_body: Option<Vec<u8>>,
        pub phone_sig: Option<Vec<u8>>,
        pub r_phone: Option<Vec<u8>>,
        pub activated: bool,
        pub staged_access_token: Option<Vec<u8>>,
        pub staged_refresh_token: Option<Vec<u8>>,
        pub staged_expires_in: Option<i64>,
        pub created_at: TimeDateTimeWithTimeZone,
        pub expires_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod requests {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_requests")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub request_id: Uuid,
        pub user_id: Uuid,
        pub runner_id: Uuid,
        pub body_ct: Vec<u8>,
        pub key_boxes: Vec<u8>,
        pub release_box: Option<Vec<u8>>,
        pub released_by: Option<Uuid>,
        pub released_at: Option<TimeDateTimeWithTimeZone>,
        pub created_at: TimeDateTimeWithTimeZone,
        pub expires_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod notices {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_notices")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub notice_id: Uuid,
        pub user_id: Uuid,
        pub runner_id: Uuid,
        pub request_id: Uuid,
        pub kind: String,
        pub body_ct: Vec<u8>,
        pub key_boxes: Vec<u8>,
        pub byte_size: i64,
        pub created_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod controls {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_runner_controls")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub runner_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub control_id: Uuid,
        pub user_id: Uuid,
        pub control_box: Vec<u8>,
        pub created_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod approver_boxes {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_runner_approver_boxes")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub runner_id: Uuid,
        #[sea_orm(primary_key, auto_increment = false)]
        pub approver_epoch: i64,
        pub user_id: Uuid,
        pub box_bytes: Vec<u8>,
        pub created_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(crate) mod manifests {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "agent_runner_manifests")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub runner_id: Uuid,
        pub user_id: Uuid,
        pub manifest_seq: i64,
        pub box_bytes: Vec<u8>,
        pub updated_at: TimeDateTimeWithTimeZone,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}
