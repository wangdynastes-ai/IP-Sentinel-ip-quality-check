import React, { useEffect, useRef, useState } from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import { Globe, MapPin, Navigation } from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

// Verified keyless ArcGIS Online tile services (note ArcGIS uses /{z}/{y}/{x})
const ESRI_DARK_BASE =
  'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}';
const ESRI_DARK_LABELS =
  'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}';
const ESRI_LIGHT_STREET =
  'https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}';

function createTileLayerGroup(theme) {
  if (theme === 'light') {
    return L.layerGroup([
      L.tileLayer(ESRI_LIGHT_STREET, {
        maxZoom: 17,
        crossOrigin: true,
      }),
    ]);
  }
  return L.layerGroup([
    L.tileLayer(ESRI_DARK_BASE, {
      maxZoom: 16,
      crossOrigin: true,
    }),
    L.tileLayer(ESRI_DARK_LABELS, {
      maxZoom: 16,
      crossOrigin: true,
      opacity: 0.92,
    }),
  ]);
}

export default function WorldMap({ geo, theme = 'dark', height = 250 }) {
  const { t } = useI18n();
  const containerRef = useRef(null);
  const mapRef = useRef(null);
  const tileGroupRef = useRef(null);
  const markerRef = useRef(null);
  const circleRef = useRef(null);
  const [zoomMode, setZoomMode] = useState('city');

  const hasCoords = typeof geo?.lat === 'number' && typeof geo?.lon === 'number';

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: hasCoords ? [geo.lat, geo.lon] : [25, 10],
      zoom: hasCoords ? 9 : 2,
      minZoom: 2,
      maxZoom: 16,
      zoomControl: false,
      attributionControl: false,
      worldCopyJump: true,
    });

    L.control.zoom({ position: 'bottomright' }).addTo(map);
    L.control
      .attribution({ position: 'bottomright', prefix: false })
      .addAttribution('© Esri · OSM')
      .addTo(map);

    const group = createTileLayerGroup(theme).addTo(map);
    mapRef.current = map;
    tileGroupRef.current = group;

    return () => {
      map.remove();
      mapRef.current = null;
      tileGroupRef.current = null;
      markerRef.current = null;
      circleRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    if (tileGroupRef.current) {
      map.removeLayer(tileGroupRef.current);
    }
    tileGroupRef.current = createTileLayerGroup(theme).addTo(map);
  }, [theme]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    if (markerRef.current) {
      map.removeLayer(markerRef.current);
      markerRef.current = null;
    }
    if (circleRef.current) {
      map.removeLayer(circleRef.current);
      circleRef.current = null;
    }

    if (!hasCoords) {
      map.setView([25, 10], 2);
      return;
    }

    const targetZoom = zoomMode === 'city' ? 9 : 3;
    map.setView([geo.lat, geo.lon], targetZoom, { animate: true });

    circleRef.current = L.circle([geo.lat, geo.lon], {
      radius: 14000,
      color: '#38bdf8',
      weight: 1.5,
      opacity: 0.65,
      fillColor: '#38bdf8',
      fillOpacity: 0.14,
    }).addTo(map);

    const pulseIcon = L.divIcon({
      className: 'sentinel-map-pin-wrap',
      html: `<div class="sentinel-map-pin"><span class="sentinel-map-ring"></span><span class="sentinel-map-dot"></span></div>`,
      iconSize: [28, 28],
      iconAnchor: [14, 14],
    });

    const locText = [geo.country, geo.region, geo.city].filter(Boolean).join(' · ');
    markerRef.current = L.marker([geo.lat, geo.lon], { icon: pulseIcon })
      .addTo(map)
      .bindTooltip(`${geo.flagEmoji || ''} ${locText}`, {
        direction: 'top',
        offset: [0, -12],
        className: 'sentinel-map-tooltip',
      });
  }, [geo?.lat, geo?.lon, geo?.country, geo?.region, geo?.city, geo?.flagEmoji, hasCoords, zoomMode]);

  const handleZoomToggle = (mode) => {
    setZoomMode(mode);
    if (mapRef.current && hasCoords) {
      mapRef.current.flyTo([geo.lat, geo.lon], mode === 'city' ? 9 : 3, { duration: 0.6 });
    }
  };

  return (
    <div className="leaflet-shell" style={{ height }}>
      <div ref={containerRef} className="leaflet-canvas" />

      {hasCoords && (
        <div className="map-float-controls">
          <button
            type="button"
            className={`map-ctrl-btn ${zoomMode === 'city' ? 'active' : ''}`}
            onClick={() => handleZoomToggle('city')}
          >
            <Navigation size={12} />
            {t('mapCityZoom')}
          </button>
          <button
            type="button"
            className={`map-ctrl-btn ${zoomMode === 'world' ? 'active' : ''}`}
            onClick={() => handleZoomToggle('world')}
          >
            <Globe size={12} />
            {t('mapWorldZoom')}
          </button>
        </div>
      )}

      <div className="map-float-badge">
        <MapPin size={13} color="var(--accent)" style={{ flexShrink: 0 }} />
        <span style={{ fontWeight: 600 }}>
          {geo?.flagEmoji} {[geo?.country, geo?.city].filter(Boolean).join(' · ') || t('unknown')}
        </span>
        <span className="mono" style={{ opacity: 0.72, fontSize: 11 }}>
          {hasCoords ? `${geo.lat.toFixed(3)}, ${geo.lon.toFixed(3)}` : t('mapNoCoords')}
        </span>
      </div>
    </div>
  );
}
