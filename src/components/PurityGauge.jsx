import React from 'react';
import { ShieldAlert, ShieldCheck, ShieldHalf } from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

const R = 70;
const C = 2 * Math.PI * R;

function tone(score) {
  if (score < 30) return { color: '#fb7185', badge: 'badge-danger', Icon: ShieldAlert };
  if (score < 55) return { color: '#fb923c', badge: 'badge-danger', Icon: ShieldAlert };
  if (score < 75) return { color: '#fbbf24', badge: 'badge-warn', Icon: ShieldHalf };
  if (score < 90) return { color: '#60a5fa', badge: 'badge-info', Icon: ShieldCheck };
  return { color: '#34d399', badge: 'badge-ok', Icon: ShieldCheck };
}

export default function PurityGauge({ purity }) {
  const { t, getPurityGrade } = useI18n();
  const score = Math.max(0, Math.min(100, purity?.score ?? 0));
  const riskScore = purity?.riskScore ?? 100 - score;
  const { color, badge, Icon } = tone(score);
  const offset = C * (1 - score / 100);

  return (
    <div className="gauge-card">
      <div className="gauge-head">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Icon size={15} color={color} />
          {t('purityScoreTitle')}
        </span>
        <span className={`tab-badge ${badge}`}>{t('riskIndex', { score: riskScore })}</span>
      </div>

      <div className="gauge-wrap">
        <svg width="180" height="180" viewBox="0 0 180 180" role="img" aria-label={`${t('purityScoreTitle')} ${score}`}>
          <defs>
            <linearGradient id="ringGrad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity="1" />
              <stop offset="100%" stopColor={color} stopOpacity="0.55" />
            </linearGradient>
          </defs>
          <circle cx="90" cy="90" r={R} fill="none" stroke="var(--surface-3)" strokeWidth="11" />
          <circle
            cx="90"
            cy="90"
            r={R}
            fill="none"
            stroke="url(#ringGrad)"
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray={C}
            strokeDashoffset={offset}
            transform="rotate(-90 90 90)"
            style={{
              transition: 'stroke-dashoffset 0.9s cubic-bezier(0.22, 1, 0.36, 1)',
              filter: `drop-shadow(0 0 8px ${color}55)`,
            }}
          />
        </svg>
        <div className="gauge-center">
          <span className="gauge-score-text" style={{ color }}>
            {score}
          </span>
          <span className="gauge-grade">{getPurityGrade(purity?.level)}</span>
        </div>
      </div>

      <div className="factor-list">
        {(purity?.factors || []).map((f, idx) => (
          <div key={idx} className="factor-item" title={f.detail}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 1, minWidth: 0 }}>
              <span style={{ fontWeight: 600, color: 'var(--text)' }}>{f.label}</span>
              <span
                style={{
                  fontSize: 11,
                  color: 'var(--text-3)',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {f.detail}
              </span>
            </div>
            <span className={`tab-badge ${f.impact === 0 ? 'badge-ok' : f.impact <= -20 ? 'badge-danger' : 'badge-warn'}`}>
              {f.impact === 0 ? t('purityCleanTag') : t('purityDeduct', { val: f.impact })}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
