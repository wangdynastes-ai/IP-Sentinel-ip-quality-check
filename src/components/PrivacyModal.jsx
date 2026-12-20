import React, { useEffect } from 'react';
import { Cloud, Database, HardDrive, ShieldCheck, X } from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

function Section({ icon: Icon, title, items }) {
  return (
    <div className="privacy-section">
      <h4 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Icon size={15} color="var(--accent)" />
        {title}
      </h4>
      <ul>
        {items.map((text, i) => (
          <li key={i}>{text}</li>
        ))}
      </ul>
    </div>
  );
}

export default function PrivacyModal({ onClose }) {
  const { t } = useI18n();

  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <div className="modal-panel" role="dialog" aria-modal="true" aria-label={t('privacyTitle')} onClick={(e) => e.stopPropagation()}>
        <div className="panel-header" style={{ marginBottom: 6 }}>
          <h3 className="panel-title">
            <ShieldCheck />
            {t('privacyTitle')}
          </h3>
          <button type="button" className="icon-btn" onClick={onClose} aria-label={t('close')}>
            <X size={17} />
          </button>
        </div>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-2)', lineHeight: 1.65 }}>{t('privacyIntro')}</p>

        <Section icon={HardDrive} title={t('privacyLocalTitle')} items={[t('privacyLocal1'), t('privacyLocal2')]} />
        <Section
          icon={Cloud}
          title={t('privacyBrowserTitle')}
          items={[t('privacyBrowser1'), t('privacyBrowser2'), t('privacyBrowser3'), t('privacyBrowser4')]}
        />
        <Section
          icon={Database}
          title={t('privacyServerTitle')}
          items={[t('privacyServer1'), t('privacyServer2'), t('privacyServer3')]}
        />

        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 22 }}>
          <button type="button" className="btn btn-primary" onClick={onClose}>
            {t('privacyClose')}
          </button>
        </div>
      </div>
    </div>
  );
}
