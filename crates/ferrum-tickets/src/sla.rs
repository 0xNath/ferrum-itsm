#![forbid(unsafe_code)]

use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc, Weekday};
use serde::{Deserialize, Serialize};

use crate::model::{Priority, Ticket};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlaStatus {
    OnTrack,
    AtRisk,
    Breached,
}

impl SlaStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OnTrack => "OnTrack",
            Self::AtRisk => "AtRisk",
            Self::Breached => "Breached",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BusinessHours {
    /// Start hour in UTC (0..=23), e.g. 8
    pub start_hour: u32,
    /// End hour in UTC (1..=24), e.g. 18
    pub end_hour: u32,
    /// Whether weekends (Saturday/Sunday) are excluded.
    pub exclude_weekends: bool,
}

impl Default for BusinessHours {
    fn default() -> Self {
        Self {
            start_hour: 8,
            end_hour: 18,
            exclude_weekends: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SlaPolicy {
    pub business_hours: BusinessHours,
    pub critical_tto_mins: i64,
    pub critical_ttr_mins: i64,
    pub high_tto_mins: i64,
    pub high_ttr_mins: i64,
    pub medium_tto_mins: i64,
    pub medium_ttr_mins: i64,
    pub low_tto_mins: i64,
    pub low_ttr_mins: i64,
}

impl Default for SlaPolicy {
    fn default() -> Self {
        Self {
            business_hours: BusinessHours::default(),
            critical_tto_mins: 15,
            critical_ttr_mins: 120,
            high_tto_mins: 30,
            high_ttr_mins: 240,
            medium_tto_mins: 120,
            medium_ttr_mins: 480,
            low_tto_mins: 240,
            low_ttr_mins: 1440,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SlaEvaluation {
    pub tto_status: SlaStatus,
    pub ttr_status: SlaStatus,
    pub effective_ttr_due_at: DateTime<Utc>,
    pub paused: bool,
}

impl SlaPolicy {
    pub fn deadlines(
        &self,
        created_at: DateTime<Utc>,
        priority: Priority,
    ) -> (DateTime<Utc>, DateTime<Utc>) {
        let (tto_mins, ttr_mins) = match priority {
            Priority::Critical => (self.critical_tto_mins, self.critical_ttr_mins),
            Priority::High => (self.high_tto_mins, self.high_ttr_mins),
            Priority::Medium => (self.medium_tto_mins, self.medium_ttr_mins),
            Priority::Low => (self.low_tto_mins, self.low_ttr_mins),
        };
        let tto = add_business_minutes(created_at, tto_mins, self.business_hours);
        let ttr = add_business_minutes(created_at, ttr_mins, self.business_hours);
        (tto, ttr)
    }

    pub fn evaluate(&self, ticket: &Ticket, now: DateTime<Utc>) -> SlaEvaluation {
        let paused = ticket.pending_started_at.is_some();
        let active_pause_secs = ticket
            .pending_started_at
            .map(|started| (now - started).num_seconds().max(0))
            .unwrap_or(0);
        let effective_ttr_due_at = ticket.ttr_due_at + Duration::seconds(active_pause_secs);

        let tto_ref = if ticket.assignee_id.is_some() {
            ticket.updated_at.min(now)
        } else {
            now
        };
        let tto_status = classify_deadline(ticket.created_at, ticket.tto_due_at, tto_ref);

        let ttr_ref = ticket.resolved_at.unwrap_or(now);
        let ttr_status = classify_deadline(ticket.created_at, effective_ttr_due_at, ttr_ref);

        SlaEvaluation {
            tto_status,
            ttr_status,
            effective_ttr_due_at,
            paused,
        }
    }
}

fn classify_deadline(
    start: DateTime<Utc>,
    due: DateTime<Utc>,
    current: DateTime<Utc>,
) -> SlaStatus {
    if current > due {
        return SlaStatus::Breached;
    }
    let total = (due - start).num_seconds().max(1);
    let remaining = (due - current).num_seconds().max(0);
    if remaining * 100 <= total * 25 {
        SlaStatus::AtRisk
    } else {
        SlaStatus::OnTrack
    }
}

/// Deterministic business-hours deadline calculator.
pub fn add_business_minutes(
    start: DateTime<Utc>,
    mut remaining_minutes: i64,
    bh: BusinessHours,
) -> DateTime<Utc> {
    if remaining_minutes <= 0 || bh.start_hour >= bh.end_hour || bh.end_hour > 24 {
        return start + Duration::minutes(remaining_minutes.max(0));
    }

    let mut cursor = align_to_business_hours(start, bh);
    while remaining_minutes > 0 {
        let day_end = cursor
            .date_naive()
            .and_hms_opt(
                bh.end_hour.min(23),
                if bh.end_hour == 24 { 59 } else { 0 },
                0,
            )
            .map(|naive| Utc.from_utc_datetime(&naive))
            .unwrap_or(cursor);
        let available_mins = (day_end - cursor).num_minutes().max(0);
        if remaining_minutes <= available_mins {
            return cursor + Duration::minutes(remaining_minutes);
        }
        remaining_minutes -= available_mins;
        let next_day = cursor.date_naive() + chrono::Days::new(1);
        let next_start = next_day
            .and_hms_opt(bh.start_hour, 0, 0)
            .map(|naive| Utc.from_utc_datetime(&naive))
            .unwrap_or(cursor + Duration::days(1));
        cursor = align_to_business_hours(next_start, bh);
    }
    cursor
}

fn align_to_business_hours(mut dt: DateTime<Utc>, bh: BusinessHours) -> DateTime<Utc> {
    loop {
        if bh.exclude_weekends && matches!(dt.weekday(), Weekday::Sat | Weekday::Sun) {
            let next_day = dt.date_naive() + chrono::Days::new(1);
            dt = Utc.from_utc_datetime(&next_day.and_hms_opt(bh.start_hour, 0, 0).unwrap());
            continue;
        }
        if dt.hour() < bh.start_hour {
            dt = Utc.from_utc_datetime(&dt.date_naive().and_hms_opt(bh.start_hour, 0, 0).unwrap());
            return dt;
        }
        if dt.hour() >= bh.end_hour {
            let next_day = dt.date_naive() + chrono::Days::new(1);
            dt = Utc.from_utc_datetime(&next_day.and_hms_opt(bh.start_hour, 0, 0).unwrap());
            continue;
        }
        return dt;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn business_hours_skips_overnight_and_weekend() {
        let bh = BusinessHours {
            start_hour: 8,
            end_hour: 18,
            exclude_weekends: true,
        };
        // Friday 2026-01-02 17:30 UTC + 60 business minutes -> Monday 2026-01-05 08:30 UTC
        let friday = Utc.with_ymd_and_hms(2026, 1, 2, 17, 30, 0).unwrap();
        let due = add_business_minutes(friday, 60, bh);
        assert_eq!(due, Utc.with_ymd_and_hms(2026, 1, 5, 8, 30, 0).unwrap());
    }

    #[test]
    fn sla_status_detects_at_risk_and_breached() {
        let start = Utc.with_ymd_and_hms(2026, 1, 5, 9, 0, 0).unwrap();
        let due = start + Duration::hours(4);
        assert_eq!(
            classify_deadline(start, due, start + Duration::hours(1)),
            SlaStatus::OnTrack
        );
        assert_eq!(
            classify_deadline(
                start,
                due,
                start + Duration::hours(3) + Duration::minutes(30)
            ),
            SlaStatus::AtRisk
        );
        assert_eq!(
            classify_deadline(start, due, due + Duration::minutes(1)),
            SlaStatus::Breached
        );
    }
}
