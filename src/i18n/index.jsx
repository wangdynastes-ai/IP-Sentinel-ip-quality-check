import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { LANGUAGES, TRANSLATIONS as BASE } from './translations.js';
import { EXTRA } from './extra.js';

// Merge override / additional strings on top of the base dictionaries
const TRANSLATIONS = Object.fromEntries(
  Object.keys(BASE).map((code) => [code, { ...BASE[code], ...(EXTRA[code] || {}) }])
);

const STORAGE_LANG_KEY = 'ip_sentinel_lang';

function detectInitialLang() {
  try {
    const saved = localStorage.getItem(STORAGE_LANG_KEY);
    if (saved && TRANSLATIONS[saved]) return saved;
  } catch {
    // ignore
  }
  const nav = (typeof navigator !== 'undefined' && (navigator.language || navigator.languages?.[0])) || 'zh-CN';
  const low = nav.toLowerCase();
  if (low.startsWith('zh-tw') || low.startsWith('zh-hk') || low.startsWith('zh-mo') || low.includes('hant')) return 'zh-TW';
  if (low.startsWith('zh')) return 'zh-CN';
  if (low.startsWith('ja')) return 'ja';
  return 'en';
}

const I18nContext = createContext(null);

export function I18nProvider({ children }) {
  const [lang, setLangState] = useState(detectInitialLang);

  const setLang = (next) => {
    if (!TRANSLATIONS[next]) return;
    setLangState(next);
    try {
      localStorage.setItem(STORAGE_LANG_KEY, next);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    const meta = LANGUAGES.find((l) => l.code === lang) || LANGUAGES[0];
    document.documentElement.lang = meta.htmlLang;
    document.title = TRANSLATIONS[lang]?.appTitle || TRANSLATIONS['zh-CN'].appTitle;
  }, [lang]);

  const value = useMemo(() => {
    const dict = TRANSLATIONS[lang] || TRANSLATIONS['zh-CN'];
    const fallback = TRANSLATIONS.en;

    const t = (key, params = null) => {
      let str = dict[key] ?? fallback[key] ?? key;
      if (params && typeof str === 'string') {
        for (const [k, v] of Object.entries(params)) {
          str = str.replaceAll(`{${k}}`, String(v ?? ''));
        }
      }
      return str;
    };

    const getPurityGrade = (level) => t(`grade_${level || 'fair'}`);
    const getIpTypeLabel = (ipType) => {
      if (!ipType) return t('unknown');
      if (ipType.code === 'residential' && ipType.vendor?.includes('Starlink')) return t('type_starlink');
      if (ipType.code === 'datacenter') {
        if (ipType.subType === 'vpn_hosting') return t('type_dc_vpn');
        if (ipType.subType === 'carrier_idc') return t('type_dc_idc');
        if (ipType.subType === 'leased_hosting') return t('type_dc_leased');
        if (ipType.subType === 'cloud_vps') return t('type_dc_cloud');
      }
      return t(`type_${ipType.code}`) !== `type_${ipType.code}` ? t(`type_${ipType.code}`) : ipType.label;
    };
    const getIspStructLabel = (struct) => {
      if (!struct?.code) return '-';
      const k = `isp_${struct.code}`;
      return dict[k] || fallback[k] || struct.label;
    };
    const getNativeLabel = (nativeCheck) => {
      if (!nativeCheck?.status) return t('unknown');
      return t(`native_${nativeCheck.status}`);
    };
    const getNativeDetail = (nativeCheck) => {
      if (!nativeCheck?.status) return '';
      return t(`native_detail_${nativeCheck.status}`, {
        reg: nativeCheck.regCountry || '?',
        geo: nativeCheck.geoCountry || '?',
        rir: nativeCheck.rir || 'RIR',
      });
    };
    const getRpkiDetail = (bgpSecurity) => {
      const st = bgpSecurity?.status || 'unknown';
      return t(`rpki_detail_${st}`);
    };
    const getDnsblCategory = (cat, fallbackLabel) => {
      const k = `cat_${cat}`;
      return dict[k] || fallback[k] || fallbackLabel;
    };

    return {
      lang,
      setLang,
      languages: LANGUAGES,
      t,
      getPurityGrade,
      getIpTypeLabel,
      getIspStructLabel,
      getNativeLabel,
      getNativeDetail,
      getRpkiDetail,
      getDnsblCategory,
    };
  }, [lang]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used within I18nProvider');
  return ctx;
}
