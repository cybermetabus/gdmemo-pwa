(function () {
  'use strict';

  const STORAGE_DATA_KEY = 'gdmemo_pwa_data_v3';
  const STORAGE_SYNC_KEY = 'gdmemo_pwa_sync_v3';
  const STORAGE_UI_KEY = 'gdmemo_pwa_ui_v3';

  const SECURE_SCHEME = 'https' + '://';
  const PLAIN_SCHEME = 'http' + '://';
  const WS_SECURE_SCHEME = 'wss' + '://';
  const WS_PLAIN_SCHEME = 'ws' + '://';

  const THEMES = [
    { id: 'yellow', label: '레몬', color: '#f2c42e' },
    { id: 'mint', label: '민트', color: '#42c287' },
    { id: 'blue', label: '스카이', color: '#45a1ed' },
    { id: 'pink', label: '코랄', color: '#ed738f' },
    { id: 'lavender', label: '라벤더', color: '#9e7deb' },
    { id: 'slate', label: '다크', color: '#5c6375' }
  ];

  const KIND_BADGES = {
    transcript: '전사 대본',
    aiSummary: '플레이북',
    mindMap: '마인드맵',
    slideDeck: '슬라이드 덱'
  };

  const SORT_MODES = [
    { id: 'updatedDesc', label: '수정일 ↓' },
    { id: 'updatedAsc', label: '수정일 ↑' },
    { id: 'createdDesc', label: '생성일 ↓' },
    { id: 'titleAsc', label: '이름 가→하' }
  ];

  // --- Pure-JS SHA-256 (Works on both HTTPS Cloud & HTTP Local Wi-Fi LAN) ---
  function sha256Hex(ascii) {
    const bytes = new TextEncoder().encode(ascii);
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];
    let H0 = 0x6a09e667, H1 = 0xbb67ae85, H2 = 0x3c6ef372, H3 = 0xa54ff53a;
    let H4 = 0x510e527f, H5 = 0x9b05688c, H6 = 0x1f83d9ab, H7 = 0x5be0cd19;

    const l = bytes.length;
    const bitLen = l * 8;
    const padLen = (((l + 8) >> 6) + 1) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[l] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);

    const W = new Int32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));

    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getInt32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = H0, b = H1, c = H2, d = H3, e = H4, f = H5, g = H6, h = H7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[i] + W[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + temp1) | 0;
        d = c; c = b; b = a; a = (temp1 + temp2) | 0;
      }
      H0 = (H0 + a) | 0; H1 = (H1 + b) | 0; H2 = (H2 + c) | 0; H3 = (H3 + d) | 0;
      H4 = (H4 + e) | 0; H5 = (H5 + f) | 0; H6 = (H6 + g) | 0; H7 = (H7 + h) | 0;
    }

    const toHex = (n) => (n >>> 0).toString(16).padStart(8, '0');
    return toHex(H0) + toHex(H1) + toHex(H2) + toHex(H3) + toHex(H4) + toHex(H5) + toHex(H6) + toHex(H7);
  }

  function newUUID() {
    if (window.crypto && window.crypto.randomUUID) {
      return window.crypto.randomUUID().toLowerCase();
    }
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      const v = c === 'x' ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    });
  }

  function normalizeBaseURL(raw) {
    let s = (raw || '').trim();
    if (!s) return '';
    while (s.endsWith('/')) s = s.slice(0, -1);
    if (!s.startsWith(SECURE_SCHEME) && !s.startsWith(PLAIN_SCHEME)) {
      s = SECURE_SCHEME + s;
    }
    return s;
  }

  // --- Application State ---
  const state = {
    folders: [],
    memos: [],
    selectedFilter: 'all', // 'all' | 'starred' | 'uncategorized' | 'trash' | 'folder:<uuid>'
    selectedMemoId: null,
    mobileView: 'list', // 'list' | 'detail'
    displayMode: 'markdown', // 'markdown' (default) | 'raw'
    activeRawMemoId: null,
    tabByMemo: {}, // memoId -> 'visual' | 'markdown' | 'raw'
    adhocMindMapMemoIds: {}, // memoId -> true (allows viewing any markdown memo as mind map)
    slideIndexByMemo: {}, // memoId -> number
    slideFullscreen: false,
    mindMapViewMode: 'radialBalanced', // 'radialBalanced' | 'rightTree' | 'mobileCards'
    mindMapZoom: 0.88,
    mindMapCenteredForMemoId: null,
    selectedMindMapNodeId: null,
    expandedFolders: {},
    searchQuery: '',
    searchScope: 'all', // 'all' ('모든 메모') | 'selected' ('선택 메모')
    searchScopePopoverOpen: false,
    detailSearchDocked: false,
    activeSearchHitIndex: 0,
    activeDocTotalHits: 0,
    shouldScrollToHit: false,
    sortIndex: 0,
    theme: 'dark', // 'dark' | 'light'
    forceDarkShield: 'auto', // 'auto' | 'on' | 'off'
    detectedBrowserForceDark: false,
    portraitLock: true,
    isMultiSelectMode: false,
    multiSelectedIds: {},
    isFolderSelectMode: false,
    selectedFolderIds: {},
    lastTypingAt: 0,
    deferredInstallPrompt: null,
    sync: {
      url: '',
      key: '',
      secret: '',
      dirtyFolders: {},
      dirtyMemos: {},
      deletedFolders: {}, // id -> iso timestamp
      deletedMemos: {},   // id -> iso timestamp
      lastCursor: null,
      pullCounter: 0,
      status: 'unconfigured', // 'unconfigured' | 'syncing' | 'synced' | 'error'
      statusText: '연결 필요',
      lastSyncedAt: null
    }
  };

  let saveLocalTimer = null;
  let pushSyncTimer = null;
  let pollIntervalId = null;
  let realtimeSocket = null;
  let realtimeHeartbeatId = null;
  let isSyncInFlight = false;
  let pendingSyncAfterFlight = false;
  let toastTimer = null;

  // --- Persistence ---
  function loadStateFromStorage() {
    try {
      const rawData = localStorage.getItem(STORAGE_DATA_KEY);
      if (rawData) {
        const parsed = JSON.parse(rawData);
        state.folders = Array.isArray(parsed.folders) ? parsed.folders : [];
        state.memos = Array.isArray(parsed.memos) ? parsed.memos : [];
      }
    } catch (_) {}

    try {
      const rawSync = localStorage.getItem(STORAGE_SYNC_KEY);
      if (rawSync) {
        const ps = JSON.parse(rawSync);
        state.sync.url = ps.url || '';
        state.sync.key = ps.key || '';
        state.sync.secret = ps.secret || '';
        state.sync.dirtyFolders = ps.dirtyFolders || {};
        state.sync.dirtyMemos = ps.dirtyMemos || {};
        state.sync.deletedFolders = ps.deletedFolders || {};
        state.sync.deletedMemos = ps.deletedMemos || {};
        state.sync.lastCursor = ps.lastCursor || null;
        state.sync.lastSyncedAt = ps.lastSyncedAt || null;
      }
    } catch (_) {}

    try {
      const defaultPhonePortraitLock = Math.min(window.screen.width || 9999, window.screen.height || 9999) <= 640;
      const rawUI = localStorage.getItem(STORAGE_UI_KEY);
      if (rawUI) {
        const ui = JSON.parse(rawUI);
        state.theme = ui.theme || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
        state.forceDarkShield = (ui.forceDarkShield === 'on' || ui.forceDarkShield === 'off') ? ui.forceDarkShield : 'auto';
        state.portraitLock = typeof ui.portraitLock === 'boolean' ? ui.portraitLock : defaultPhonePortraitLock;
        state.displayMode = ui.displayMode === 'raw' ? 'raw' : 'markdown';
        state.expandedFolders = ui.expandedFolders || {};
        state.sortIndex = typeof ui.sortIndex === 'number' ? ui.sortIndex % SORT_MODES.length : 0;
      } else {
        state.theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
        state.portraitLock = defaultPhonePortraitLock;
      }
    } catch (_) {}
  }

  function persistDataNow() {
    try {
      localStorage.setItem(STORAGE_DATA_KEY, JSON.stringify({
        folders: state.folders,
        memos: state.memos
      }));
    } catch (_) {}
  }

  function persistSyncNow() {
    try {
      localStorage.setItem(STORAGE_SYNC_KEY, JSON.stringify({
        url: state.sync.url,
        key: state.sync.key,
        secret: state.sync.secret,
        dirtyFolders: state.sync.dirtyFolders,
        dirtyMemos: state.sync.dirtyMemos,
        deletedFolders: state.sync.deletedFolders,
        deletedMemos: state.sync.deletedMemos,
        lastCursor: state.sync.lastCursor,
        lastSyncedAt: state.sync.lastSyncedAt
      }));
    } catch (_) {}
  }

  function persistUINow() {
    try {
      localStorage.setItem(STORAGE_UI_KEY, JSON.stringify({
        theme: state.theme,
        forceDarkShield: state.forceDarkShield,
        portraitLock: state.portraitLock,
        displayMode: state.displayMode,
        expandedFolders: state.expandedFolders,
        sortIndex: state.sortIndex
      }));
    } catch (_) {}
  }

  function schedulePersistAndSync(changedFolderIds, changedMemoIds) {
    const nowIso = new Date().toISOString();
    (changedFolderIds || []).forEach((id) => {
      if (id) state.sync.dirtyFolders[id.toLowerCase()] = nowIso;
    });
    (changedMemoIds || []).forEach((id) => {
      if (id) state.sync.dirtyMemos[id.toLowerCase()] = nowIso;
    });
    persistSyncNow();

    clearTimeout(saveLocalTimer);
    saveLocalTimer = setTimeout(persistDataNow, 180);

    if (isSyncConfigured()) {
      clearTimeout(pushSyncTimer);
      pushSyncTimer = setTimeout(() => {
        syncWithSupabase(false);
      }, 650);
    }
  }

  // --- QR #hash 1-Second Auto-Onboarding ---
  function checkHashOnboarding() {
    const hash = window.location.hash;
    if (!hash || hash.length < 5) return false;
    const params = new URLSearchParams(hash.slice(1));
    const url = params.get('url');
    const key = params.get('key');
    const secret = params.get('secret');

    if (url && key && secret) {
      const normalized = normalizeBaseURL(url);
      const changedWorkspace = (state.sync.url !== normalized || state.sync.secret !== secret.trim());
      state.sync.url = normalized;
      state.sync.key = key.trim();
      state.sync.secret = secret.trim();
      if (changedWorkspace) {
        state.sync.lastCursor = null;
        state.sync.pullCounter = 0;
        // Mark existing local memos dirty so initial merge pushes any offline notes too
        state.folders.forEach((f) => { state.sync.dirtyFolders[f.id] = f.updatedAt; });
        state.memos.forEach((m) => { state.sync.dirtyMemos[m.id] = m.updatedAt; });
      }
      persistSyncNow();
      history.replaceState(null, '', window.location.pathname + window.location.search);
      showToast('🎉 Mac GDMemo와 클라우드 연결 완료! 실시간 동기화를 시작합니다.');
      return true;
    }
    return false;
  }

  function isSyncConfigured() {
    return Boolean(state.sync.url && state.sync.key && state.sync.secret);
  }

  // --- Supabase Bidirectional Delta + Tombstone Sync ---
  function buildHeaders(syncHash, extra) {
    const h = Object.assign({
      'apikey': state.sync.key,
      'Authorization': 'Bearer ' + state.sync.key,
      'x-gdmemo-sync-hash': syncHash,
      'Content-Type': 'application/json'
    }, extra || {});
    return h;
  }

  async function syncWithSupabase(forceFullPull) {
    if (!isSyncConfigured()) {
      updateSyncIndicators('unconfigured', '연결 필요');
      return;
    }
    if (!navigator.onLine) {
      updateSyncIndicators('error', '오프라인 (자동 대기)');
      return;
    }
    if (isSyncInFlight) {
      pendingSyncAfterFlight = true;
      return;
    }

    isSyncInFlight = true;
    updateSyncIndicators('syncing', '동기화 중...');

    const baseUrl = normalizeBaseURL(state.sync.url);
    const syncHash = sha256Hex(state.sync.secret.trim());

    try {
      // 1. Push dirty or deleted folders
      const folderUpsertRows = [];
      const pushedFolderIds = [];
      const pushedDeletedFolderIds = [];

      Object.keys(state.sync.dirtyFolders).forEach((fid) => {
        const f = state.folders.find((item) => item.id.toLowerCase() === fid.toLowerCase());
        if (f) {
          pushedFolderIds.push(fid);
          folderUpsertRows.push({
            id: f.id.toLowerCase(),
            sync_key_hash: syncHash,
            name: f.name || '새 폴더',
            parent_id: f.parentId ? f.parentId.toLowerCase() : null,
            sort_order: typeof f.sortOrder === 'number' ? f.sortOrder : null,
            created_at: f.createdAt || new Date().toISOString(),
            updated_at: f.updatedAt || new Date().toISOString(),
            deleted_at: null
          });
        }
      });

      Object.keys(state.sync.deletedFolders).forEach((fid) => {
        const ts = state.sync.deletedFolders[fid];
        pushedDeletedFolderIds.push(fid);
        folderUpsertRows.push({
          id: fid.toLowerCase(),
          sync_key_hash: syncHash,
          name: '',
          parent_id: null,
          sort_order: null,
          created_at: ts,
          updated_at: ts,
          deleted_at: ts
        });
      });

      let pushedAnything = false;

      if (folderUpsertRows.length > 0) {
        const resF = await fetch(baseUrl + '/rest/v1/gdmemo_folders?on_conflict=id', {
          method: 'POST',
          headers: buildHeaders(syncHash, { 'Prefer': 'resolution=merge-duplicates,return=minimal' }),
          body: JSON.stringify(folderUpsertRows)
        });
        if (!resF.ok) {
          const errTxt = await resF.text();
          throw new Error('폴더 업로드 오류 (' + resF.status + '): ' + errTxt.slice(0, 120));
        }
        pushedFolderIds.forEach((id) => delete state.sync.dirtyFolders[id]);
        pushedDeletedFolderIds.forEach((id) => delete state.sync.deletedFolders[id]);
        pushedAnything = true;
      }

      // 2. Push dirty or deleted memos
      const memoUpsertRows = [];
      const pushedMemoIds = [];
      const pushedDeletedMemoIds = [];

      Object.keys(state.sync.dirtyMemos).forEach((mid) => {
        const m = state.memos.find((item) => item.id.toLowerCase() === mid.toLowerCase());
        if (m) {
          pushedMemoIds.push(mid);
          memoUpsertRows.push({
            id: m.id.toLowerCase(),
            sync_key_hash: syncHash,
            title: m.title || '',
            content: m.content || '',
            folder_id: m.folderId ? m.folderId.toLowerCase() : null,
            theme: m.theme || 'yellow',
            is_starred: Boolean(m.isStarred),
            is_trashed: Boolean(m.isTrashed),
            font_size: typeof m.fontSize === 'number' ? m.fontSize : 14.0,
            kind: m.kind || 'note',
            linked_memo_id: m.linkedMemoId ? m.linkedMemoId.toLowerCase() : null,
            mind_map_json: m.mindMapData || null,
            slide_deck_json: m.slideDeckData || null,
            created_at: m.createdAt || new Date().toISOString(),
            updated_at: m.updatedAt || new Date().toISOString(),
            deleted_at: null
          });
        }
      });

      Object.keys(state.sync.deletedMemos).forEach((mid) => {
        const ts = state.sync.deletedMemos[mid];
        pushedDeletedMemoIds.push(mid);
        memoUpsertRows.push({
          id: mid.toLowerCase(),
          sync_key_hash: syncHash,
          title: '',
          content: '',
          folder_id: null,
          theme: 'yellow',
          is_starred: false,
          is_trashed: true,
          font_size: 14.0,
          kind: 'note',
          linked_memo_id: null,
          mind_map_json: null,
          slide_deck_json: null,
          created_at: ts,
          updated_at: ts,
          deleted_at: ts
        });
      });

      if (memoUpsertRows.length > 0) {
        const dedupMemoMap = new Map();
        memoUpsertRows.forEach((row) => dedupMemoMap.set(row.id, row));
        const uniqueMemoRows = Array.from(dedupMemoMap.values());
        for (let offset = 0; offset < uniqueMemoRows.length; offset += 25) {
          const slice = uniqueMemoRows.slice(offset, offset + 25);
          const resM = await fetch(baseUrl + '/rest/v1/gdmemo_memos?on_conflict=id', {
            method: 'POST',
            headers: buildHeaders(syncHash, { 'Prefer': 'resolution=merge-duplicates,return=minimal' }),
            body: JSON.stringify(slice)
          });
          if (!resM.ok) {
            const errTxt = await resM.text();
            throw new Error('메모 업로드 오류 (' + resM.status + '): ' + errTxt.slice(0, 120));
          }
        }
        pushedMemoIds.forEach((id) => delete state.sync.dirtyMemos[id]);
        pushedDeletedMemoIds.forEach((id) => delete state.sync.deletedMemos[id]);
        pushedAnything = true;
      }

      if (pushedAnything) {
        sendRealtimeBroadcastPing(baseUrl, syncHash);
      }

      // 3. Pull remote changes (full pull initially or every 15 cycles; incremental delta otherwise)
      state.sync.pullCounter = (state.sync.pullCounter || 0) + 1;
      const doFull = Boolean(forceFullPull || !state.sync.lastCursor || state.sync.pullCounter % 15 === 1);
      let cursorQuery = '';
      if (!doFull && state.sync.lastCursor) {
        // Subtract 3 seconds safety window for clock skew
        const safeTime = new Date(Math.max(0, Date.parse(state.sync.lastCursor) - 3000)).toISOString();
        cursorQuery = '&updated_at=gte.' + encodeURIComponent(safeTime);
      }

      const [pullFoldersRes, pullMemosRes] = await Promise.all([
        fetch(baseUrl + '/rest/v1/gdmemo_folders?select=*&order=updated_at.asc' + cursorQuery, {
          method: 'GET',
          headers: buildHeaders(syncHash)
        }),
        fetch(baseUrl + '/rest/v1/gdmemo_memos?select=*&order=updated_at.asc' + cursorQuery, {
          method: 'GET',
          headers: buildHeaders(syncHash)
        })
      ]);

      if (!pullFoldersRes.ok || !pullMemosRes.ok) {
        const bad = !pullFoldersRes.ok ? pullFoldersRes : pullMemosRes;
        const txt = await bad.text();
        if (bad.status === 404 || txt.includes('PGRST205') || txt.includes('42P01')) {
          throw new Error('Supabase에 테이블이 아직 없습니다. Mac 앱 1단계의 [SQL 스키마 복사]를 Supabase SQL Editor에서 실행해 주세요.');
        }
        throw new Error('클라우드 조회 오류 (' + bad.status + '): ' + txt.slice(0, 100));
      }

      const remoteFolders = await pullFoldersRes.json();
      const remoteMemos = await pullMemosRes.json();

      const uiChanged = mergeRemoteRecords(remoteFolders, remoteMemos);

      // If remote is completely empty on first connection and we have local data, push all local data once
      if (doFull && remoteFolders.length === 0 && remoteMemos.length === 0 && (state.folders.length > 0 || state.memos.length > 0)) {
        state.folders.forEach((f) => { state.sync.dirtyFolders[f.id.toLowerCase()] = f.updatedAt; });
        state.memos.forEach((m) => { state.sync.dirtyMemos[m.id.toLowerCase()] = m.updatedAt; });
        pendingSyncAfterFlight = true;
      }

      let maxTs = state.sync.lastCursor ? Date.parse(state.sync.lastCursor) : 0;
      remoteFolders.forEach((r) => {
        const t = Date.parse(r.updated_at || '');
        if (!isNaN(t) && t > maxTs) maxTs = t;
      });
      remoteMemos.forEach((r) => {
        const t = Date.parse(r.updated_at || '');
        if (!isNaN(t) && t > maxTs) maxTs = t;
      });
      state.sync.lastCursor = maxTs > 0 ? new Date(maxTs).toISOString() : new Date().toISOString();
      state.sync.lastSyncedAt = new Date().toISOString();
      persistSyncNow();

      if (uiChanged) {
        persistDataNow();
        renderAll(true);
      }

      updateSyncIndicators('synced', '실시간 동기화됨');
      ensureRealtimeSocket(baseUrl, syncHash);
    } catch (err) {
      updateSyncIndicators('error', '동기화 오류');
      const statusBox = document.getElementById('sync-modal-status');
      if (statusBox) {
        statusBox.textContent = '⚠️ ' + (err && err.message ? err.message : String(err));
      }
    } finally {
      isSyncInFlight = false;
      if (pendingSyncAfterFlight) {
        pendingSyncAfterFlight = false;
        setTimeout(() => syncWithSupabase(false), 250);
      }
    }
  }

  function sendRealtimeBroadcastPing(baseUrl, syncHash) {
    const topic = 'gdmemo-' + syncHash.slice(0, 20);
    fetch(baseUrl + '/realtime/v1/api/broadcast', {
      method: 'POST',
      headers: {
        'apikey': state.sync.key,
        'Authorization': 'Bearer ' + state.sync.key,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        messages: [
          { topic: topic, event: 'sync_ping', payload: { ts: Date.now() } }
        ]
      })
    }).catch(() => {});
  }

  function ensureRealtimeSocket(baseUrl, syncHash) {
    if (realtimeSocket && (realtimeSocket.readyState === WebSocket.OPEN || realtimeSocket.readyState === WebSocket.CONNECTING)) {
      return;
    }
    try {
      let wsBase = baseUrl;
      if (wsBase.startsWith(SECURE_SCHEME)) {
        wsBase = WS_SECURE_SCHEME + wsBase.slice(SECURE_SCHEME.length);
      } else if (wsBase.startsWith(PLAIN_SCHEME)) {
        wsBase = WS_PLAIN_SCHEME + wsBase.slice(PLAIN_SCHEME.length);
      }
      const wsUrl = wsBase + '/realtime/v1/websocket?apikey=' + encodeURIComponent(state.sync.key) + '&vsn=1.0.0';
      const ws = new WebSocket(wsUrl);
      realtimeSocket = ws;
      const topic = 'realtime:gdmemo-' + syncHash.slice(0, 20);

      ws.onopen = () => {
        ws.send(JSON.stringify({
          topic: topic,
          event: 'phx_join',
          payload: { config: { broadcast: { self: false } } },
          ref: '1'
        }));
        clearInterval(realtimeHeartbeatId);
        realtimeHeartbeatId = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ topic: 'phoenix', event: 'heartbeat', payload: {}, ref: String(Date.now()) }));
          }
        }, 25000);
      };

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg && msg.event === 'broadcast') {
            syncWithSupabase(false);
          }
        } catch (_) {}
      };

      ws.onclose = () => {
        clearInterval(realtimeHeartbeatId);
        realtimeSocket = null;
      };
      ws.onerror = () => {
        try { ws.close(); } catch (_) {}
      };
    } catch (_) {}
  }

  function mergeRemoteRecords(remoteFolders, remoteMemos) {
    let changed = false;
    const folderMap = new Map();
    state.folders.forEach((f) => folderMap.set(f.id.toLowerCase(), f));

    (remoteFolders || []).forEach((rf) => {
      if (!rf || !rf.id) return;
      const id = String(rf.id).toLowerCase();
      if (state.sync.dirtyFolders[id] || state.sync.deletedFolders[id]) return;

      const remoteTime = Date.parse(rf.updated_at || '') || 0;
      const existing = folderMap.get(id);
      const localTime = existing ? (Date.parse(existing.updatedAt || '') || 0) : -1;

      if (rf.deleted_at) {
        if (existing && remoteTime >= localTime) {
          folderMap.delete(id);
          changed = true;
        }
        return;
      }

      if (!existing || remoteTime > localTime) {
        folderMap.set(id, {
          id: id,
          name: rf.name || '폴더',
          parentId: rf.parent_id ? String(rf.parent_id).toLowerCase() : null,
          sortOrder: typeof rf.sort_order === 'number' ? rf.sort_order : null,
          createdAt: rf.created_at || new Date().toISOString(),
          updatedAt: rf.updated_at || new Date().toISOString()
        });
        changed = true;
      }
    });

    const memoMap = new Map();
    state.memos.forEach((m) => memoMap.set(m.id.toLowerCase(), m));
    const activelyTypingSelected = (Date.now() - state.lastTypingAt < 2500) ? state.selectedMemoId : null;

    (remoteMemos || []).forEach((rm) => {
      if (!rm || !rm.id) return;
      const id = String(rm.id).toLowerCase();
      if (state.sync.dirtyMemos[id] || state.sync.deletedMemos[id]) return;
      if (activelyTypingSelected && activelyTypingSelected.toLowerCase() === id) return;

      const remoteTime = Date.parse(rm.updated_at || '') || 0;
      const existing = memoMap.get(id);
      const localTime = existing ? (Date.parse(existing.updatedAt || '') || 0) : -1;

      if (rm.deleted_at) {
        if (existing && remoteTime >= localTime) {
          memoMap.delete(id);
          if (state.selectedMemoId && state.selectedMemoId.toLowerCase() === id) {
            state.selectedMemoId = null;
          }
          changed = true;
        }
        return;
      }

      const countCaptures = (d) => (d && Array.isArray(d.slides)) ? d.slides.filter((s) => Boolean(s && s.capturedImageDataURL)).length : 0;
      const hasNewCaptures = existing && countCaptures(rm.slide_deck_json) > countCaptures(existing.slideDeckData);
      const extractRemoteComment = (txt) => {
        const m = String(txt || '').match(/^<!--\s*(REMOTE_[A-Z_]+:[^>]*?)\s*-->/);
        return m ? m[1] : '';
      };
      const getEngine = (sd, mm, txt) => String((sd && sd.generatedEngineLabel) || (mm && mm.generatedEngineLabel) || extractRemoteComment(txt) || '');
      const prevEngine = existing ? getEngine(existing.slideDeckData, existing.mindMapData, existing.content) : '';
      const nextEngine = getEngine(rm.slide_deck_json, rm.mind_map_json, rm.content);
      const remoteCmdAdvanced = Boolean(existing && prevEngine.startsWith('REMOTE_') && nextEngine !== prevEngine);
      if (!existing || remoteTime > localTime || (remoteTime >= localTime && hasNewCaptures) || remoteCmdAdvanced) {
        memoMap.set(id, {
          id: id,
          title: rm.title || '',
          content: rm.content || '',
          folderId: rm.folder_id ? String(rm.folder_id).toLowerCase() : null,
          theme: rm.theme || 'yellow',
          isStarred: Boolean(rm.is_starred),
          isTrashed: Boolean(rm.is_trashed),
          fontSize: typeof rm.font_size === 'number' ? rm.font_size : 14.0,
          kind: rm.kind || 'note',
          linkedMemoId: rm.linked_memo_id ? String(rm.linked_memo_id).toLowerCase() : null,
          mindMapData: rm.mind_map_json || null,
          slideDeckData: rm.slide_deck_json || null,
          createdAt: rm.created_at || new Date().toISOString(),
          updatedAt: rm.updated_at || new Date().toISOString()
        });
        changed = true;
        if (remoteCmdAdvanced && !nextEngine.startsWith('REMOTE_')) {
          setTimeout(() => showToast('🎉 Mac AI 합성 완료! 메모가 최신 결과로 업데이트되었습니다.'), 120);
        }
      }
    });

    if (changed) {
      state.folders = Array.from(folderMap.values());
      state.memos = Array.from(memoMap.values());
      if (!state.selectedMemoId && window.innerWidth >= 820) {
        const first = getFilteredMemos()[0];
        if (first) state.selectedMemoId = first.id;
      }
    }
    return changed;
  }

  function updateSyncIndicators(status, text) {
    state.sync.status = status;
    state.sync.statusText = text;
    const dotClass = status === 'synced' ? 'green' : (status === 'syncing' ? 'blue' : (status === 'error' ? 'orange' : 'gray'));

    const topDot = document.getElementById('top-sync-dot');
    const topTxt = document.getElementById('top-sync-text');
    const drwDot = document.getElementById('drawer-sync-dot');
    const drwTxt = document.getElementById('drawer-sync-label');

    if (topDot) topDot.className = 'sync-dot ' + dotClass;
    if (topTxt) topTxt.textContent = text;
    if (drwDot) drwDot.className = 'sync-dot ' + dotClass;
    if (drwTxt) drwTxt.textContent = status === 'synced' ? '실시간 동기화 연결됨' : text;
  }

  // --- Folder & Memo Helpers ---
  function getFolder(id) {
    if (!id) return null;
    return state.folders.find((f) => f.id.toLowerCase() === id.toLowerCase()) || null;
  }

  function compareSiblingFolders(a, b) {
    if (typeof a.sortOrder === 'number' && typeof b.sortOrder === 'number' && a.sortOrder !== b.sortOrder) {
      return a.sortOrder - b.sortOrder;
    }
    if (typeof a.sortOrder === 'number' && typeof b.sortOrder !== 'number') return -1;
    if (typeof a.sortOrder !== 'number' && typeof b.sortOrder === 'number') return 1;
    return (a.name || '').localeCompare(b.name || '', 'ko');
  }

  function getChildFolders(parentId) {
    return state.folders
      .filter((f) => (parentId ? (f.parentId && f.parentId.toLowerCase() === parentId.toLowerCase()) : !f.parentId))
      .sort(compareSiblingFolders);
  }

  function getAllDescendantFolderIds(rootId) {
    const result = new Set([rootId.toLowerCase()]);
    const queue = [rootId.toLowerCase()];
    while (queue.length > 0) {
      const cur = queue.shift();
      state.folders.forEach((f) => {
        if (f.parentId && f.parentId.toLowerCase() === cur && !result.has(f.id.toLowerCase())) {
          result.add(f.id.toLowerCase());
          queue.push(f.id.toLowerCase());
        }
      });
    }
    return result;
  }

  function getFolderBreadcrumb(folderId) {
    if (!folderId) return '미분류';
    const names = [];
    const visited = new Set();
    let cur = folderId;
    while (cur && !visited.has(cur.toLowerCase())) {
      visited.add(cur.toLowerCase());
      const f = getFolder(cur);
      if (!f) break;
      names.unshift(f.name);
      cur = f.parentId;
    }
    return names.length ? names.join(' / ') : '미분류';
  }

  function flattenFolders(parentId, depth, list) {
    const out = list || [];
    const d = depth || 0;
    getChildFolders(parentId).forEach((f) => {
      out.push({ folder: f, depth: d, path: getFolderBreadcrumb(f.id) });
      flattenFolders(f.id, d + 1, out);
    });
    return out;
  }

  function stripMarkdownForPreview(line) {
    let s = (line || '').trim();
    if (!s || s.startsWith('```') || s.startsWith('~~~')) return '';
    if (/^[-*_]{3,}$/.test(s.replace(/\s+/g, ''))) return '';
    s = s.replace(/^#{1,6}\s+/, '');
    s = s.replace(/^>+\s*/, '');
    s = s.replace(/^([-*+•])\s+\[[xX ]\]\s+/, '');
    s = s.replace(/^([-*+•]|\d+\.)\s+/, '');
    s = s.replace(/\*\*\*|\*\*|~~|`/g, '');
    return s.trim();
  }

  function getDisplayTitle(memo) {
    const t = (memo.title || '').trim();
    if (t) return t;
    const lines = (memo.content || '').split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const cleaned = stripMarkdownForPreview(lines[i]);
      if (cleaned) return cleaned;
    }
    return '제목 없는 메모';
  }

  function getPreviewSnippet(memo) {
    if (memo.kind === 'mindMap' && memo.mindMapData && memo.mindMapData.root) {
      const kids = Array.isArray(memo.mindMapData.root.children) ? memo.mindMapData.root.children : [];
      const names = kids.slice(0, 4).map((c) => c.title).filter(Boolean).join(' · ');
      return names ? ('핵심 축: ' + names) : ('마인드맵 (' + (memo.mindMapData.root.title || '') + ')');
    }
    if (memo.kind === 'slideDeck' && memo.slideDeckData && Array.isArray(memo.slideDeckData.slides)) {
      const sList = memo.slideDeckData.slides;
      const heads = sList.slice(0, 2).map((s) => s.headlineTitle).filter(Boolean).join(' / ');
      return '총 ' + sList.length + '장 슬라이드' + (heads ? ' · ' + heads : '');
    }
    const lines = (memo.content || '')
      .split(/\r?\n/)
      .map(stripMarkdownForPreview)
      .filter(Boolean);
    if (!lines.length) return '내용 없음';
    const hasTitle = Boolean((memo.title || '').trim());
    if (!hasTitle && lines.length > 1) {
      return lines.slice(1, 4).join(' ');
    }
    return lines.slice(0, 3).join(' ');
  }

  function getMemoCountForFilter(filter) {
    const active = state.memos.filter((m) => !m.isTrashed);
    if (filter === 'all') return active.length;
    if (filter === 'starred') return active.filter((m) => m.isStarred).length;
    if (filter === 'uncategorized') return active.filter((m) => !m.folderId).length;
    if (filter === 'trash') return state.memos.filter((m) => m.isTrashed).length;
    if (filter.startsWith('folder:')) {
      const fid = filter.slice(7);
      const valid = getAllDescendantFolderIds(fid);
      return active.filter((m) => m.folderId && valid.has(m.folderId.toLowerCase())).length;
    }
    return 0;
  }

  function getSearchableMemoText(memo) {
    if (!memo) return '';
    const parts = [memo.title || '', memo.content || ''];
    if (memo.slideDeckData && Array.isArray(memo.slideDeckData.slides)) {
      parts.push(memo.slideDeckData.deckTitle || '', memo.slideDeckData.deckSubtitle || '');
      memo.slideDeckData.slides.forEach((s) => {
        parts.push(s.categoryTag || '', s.headlineTitle || '', s.governingTakeaway || '', s.businessActionTip || '');
        if (Array.isArray(s.keyBullets)) parts.push(s.keyBullets.join(' '));
      });
    }
    if (memo.mindMapData && memo.mindMapData.root) {
      const walk = (n) => {
        parts.push(n.title || '', n.subtitle || '');
        if (Array.isArray(n.children)) n.children.forEach(walk);
      };
      walk(memo.mindMapData.root);
    }
    return parts.join('\n');
  }

  function countMemoOccurrences(memo, rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!memo || !q) return 0;
    const hay = getSearchableMemoText(memo).toLowerCase();
    let count = 0;
    let pos = 0;
    while (pos < hay.length) {
      const idx = hay.indexOf(q, pos);
      if (idx === -1) break;
      count++;
      pos = idx + Math.max(1, q.length);
    }
    return count;
  }

  function getSearchContextSnippet(memo, rawQuery) {
    const q = String(rawQuery || '').trim();
    if (!q) return getPreviewSnippet(memo);
    const flat = (memo.content || '').replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim();
    const low = flat.toLowerCase();
    const idx = low.indexOf(q.toLowerCase());
    if (idx !== -1) {
      const start = Math.max(0, idx - 26);
      const end = Math.min(flat.length, idx + q.length + 48);
      return (start > 0 ? '…' : '') + flat.slice(start, end).trim() + (end < flat.length ? '…' : '');
    }
    return getPreviewSnippet(memo);
  }

  function highlightEscapedTextHtml(text, rawQuery) {
    const q = String(rawQuery || '').trim();
    if (!q) return escapeHtml(text);
    const src = String(text || '');
    const lowSrc = src.toLowerCase();
    const lowQ = q.toLowerCase();
    let out = '';
    let pos = 0;
    while (pos < src.length) {
      const idx = lowSrc.indexOf(lowQ, pos);
      if (idx === -1) {
        out += escapeHtml(src.slice(pos));
        break;
      }
      out += escapeHtml(src.slice(pos, idx));
      out += '<mark class="search-hit">' + escapeHtml(src.slice(idx, idx + q.length)) + '</mark>';
      pos = idx + Math.max(1, q.length);
    }
    return out;
  }

  function getEffectiveSelectedScopeIds() {
    const multiIds = Object.keys(state.multiSelectedIds).filter((id) => Boolean(state.multiSelectedIds[id]));
    if (state.isMultiSelectMode && multiIds.length > 0) return multiIds;
    if (state.selectedMemoId) return [state.selectedMemoId];
    return [];
  }

  function getBaseFilterMemos() {
    if (state.selectedFilter === 'trash') {
      return state.memos.filter((m) => m.isTrashed);
    }
    const active = state.memos.filter((m) => !m.isTrashed);
    if (state.selectedFilter === 'all') return active;
    if (state.selectedFilter === 'starred') return active.filter((m) => m.isStarred);
    if (state.selectedFilter === 'uncategorized') return active.filter((m) => !m.folderId);
    if (state.selectedFilter.startsWith('folder:')) {
      const fid = state.selectedFilter.slice(7);
      const valid = getAllDescendantFolderIds(fid);
      return active.filter((m) => m.folderId && valid.has(m.folderId.toLowerCase()));
    }
    return active;
  }

  function getFilteredMemos() {
    const q = (state.searchQuery || '').trim().toLowerCase();
    let list = [];

    if (!q) {
      list = getBaseFilterMemos();
    } else if (state.searchScope === 'all') {
      const pool = state.selectedFilter === 'trash'
        ? state.memos.filter((m) => m.isTrashed)
        : state.memos.filter((m) => !m.isTrashed);
      list = pool.filter((m) =>
        getSearchableMemoText(m).toLowerCase().includes(q) ||
        getFolderBreadcrumb(m.folderId).toLowerCase().includes(q)
      );
    } else {
      const targetIds = new Set(getEffectiveSelectedScopeIds());
      const pool = (state.selectedFilter === 'trash'
        ? state.memos.filter((m) => m.isTrashed)
        : state.memos.filter((m) => !m.isTrashed)).filter((m) => targetIds.has(m.id));
      list = pool.filter((m) => {
        if (pool.length === 1 && m.id === state.selectedMemoId) return true;
        return getSearchableMemoText(m).toLowerCase().includes(q);
      });
    }

    const sortMode = SORT_MODES[state.sortIndex].id;
    return list.slice().sort((a, b) => {
      if (Boolean(a.isStarred) !== Boolean(b.isStarred)) {
        return a.isStarred ? -1 : 1;
      }
      if (sortMode === 'updatedAsc') {
        return (Date.parse(a.updatedAt) || 0) - (Date.parse(b.updatedAt) || 0);
      }
      if (sortMode === 'createdDesc') {
        return (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0);
      }
      if (sortMode === 'titleAsc') {
        return getDisplayTitle(a).localeCompare(getDisplayTitle(b), 'ko');
      }
      return (Date.parse(b.updatedAt) || 0) - (Date.parse(a.updatedAt) || 0);
    });
  }

  function getThemeColor(themeId) {
    const found = THEMES.find((t) => t.id === themeId);
    return found ? found.color : '#f2c42e';
  }

  function formatShortDate(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    return (d.getMonth() + 1) + '월 ' + d.getDate() + '일 ' +
      String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }

  // --- Korean-Safe Markdown Parser & Renderer (Matches Mac GDMemo v2.9+) ---
  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderInlineMarkdown(text) {
    let escaped = escapeHtml(text);
    const codeTokens = [];
    // Protect inline code spans first
    escaped = escaped.replace(/`([^`]+)`/g, (_, codeBody) => {
      const idx = codeTokens.length;
      codeTokens.push('<code class="md-inline-code">' + codeBody + '</code>');
      return '\u0000CODE' + idx + '\u0000';
    });

    // Bold+Italic, Bold (works seamlessly even before Korean particles like **상품**은), Strikethrough, Italic
    escaped = escaped.replace(/\*\*\*(.+?)\*\*\*/g, '<strong><em>$1</em></strong>');
    escaped = escaped.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
    escaped = escaped.replace(/~~(.+?)~~/g, '<del>$1</del>');
    escaped = escaped.replace(/(^|[^*])\*([^*\s][^*]*?)\*(?!\*)/g, '$1<em>$2</em>');

    escaped = escaped.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeTokens[Number(idx)] || '');
    return escaped;
  }

  function renderMarkdownInto(container, content, isTrashed, memoId) {
    container.innerHTML = '';
    let raw = (content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const remoteMatch = raw.match(/^<!--\s*(REMOTE_[A-Z_]+:[^>]*?)\s*-->\s*/);
    if (remoteMatch) {
      const banner = buildRemoteStatusBanner(remoteMatch[1]);
      if (banner) {
        banner.style.marginBottom = '14px';
        container.appendChild(banner);
      }
      raw = raw.slice(remoteMatch[0].length);
    }
    if (!raw.trim()) {
      const emptyP = document.createElement('p');
      emptyP.style.color = 'var(--text-muted)';
      emptyP.textContent = '내용이 비어 있습니다. 상단 [원문·편집]을 눌러 작성해 보세요.';
      container.appendChild(emptyP);
      return;
    }

    const lines = raw.split('\n');
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      // Blank line
      if (!trimmed) {
        i++;
        continue;
      }

      // 1. Fenced Code / Script Block (```text ... ```)
      if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
        const fence = trimmed.slice(0, 3);
        const lang = trimmed.slice(3).trim();
        const codeLines = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith(fence)) {
          codeLines.push(lines[i]);
          i++;
        }
        if (i < lines.length) i++; // skip closing fence

        const codeText = codeLines.join('\n');
        const card = document.createElement('div');
        card.className = 'md-code-card';

        const header = document.createElement('div');
        header.className = 'md-code-header';
        const titleSpan = document.createElement('span');
        titleSpan.textContent = (!lang || lang.toLowerCase() === 'text' || lang.toLowerCase() === 'txt')
          ? '대본 / 텍스트 블록'
          : lang.toUpperCase();

        const copyBtn = document.createElement('button');
        copyBtn.type = 'button';
        copyBtn.className = 'md-copy-btn';
        copyBtn.textContent = '복사';
        copyBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          copyTextToClipboard(codeText, () => {
            copyBtn.textContent = '✓ 복사됨';
            setTimeout(() => { copyBtn.textContent = '복사'; }, 1400);
          });
        });

        header.appendChild(titleSpan);
        header.appendChild(copyBtn);

        const pre = document.createElement('pre');
        pre.className = 'md-code-pre';
        pre.textContent = codeText;

        card.appendChild(header);
        card.appendChild(pre);
        container.appendChild(card);
        continue;
      }

      // 2. Horizontal Rule
      const compact = trimmed.replace(/\s+/g, '');
      if (compact.length >= 3 && (/^[-]+$/.test(compact) || /^[*]+$/.test(compact) || /^[_]+$/.test(compact))) {
        const hr = document.createElement('hr');
        hr.className = 'md-divider';
        container.appendChild(hr);
        i++;
        continue;
      }

      // 3. Heading (# ~ ######)
      const hMatch = trimmed.match(/^(#{1,6})\s+(.+)$/);
      if (hMatch) {
        const level = Math.min(4, hMatch[1].length);
        const hEl = document.createElement('h' + level);
        hEl.innerHTML = renderInlineMarkdown(hMatch[2]);
        container.appendChild(hEl);
        i++;
        continue;
      }

      // 4. Pipe Table
      if (trimmed.includes('|') && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
        const parseRow = (r) => {
          let s = r.trim();
          if (s.startsWith('|')) s = s.slice(1);
          if (s.endsWith('|')) s = s.slice(0, -1);
          return s.split('|').map((c) => c.trim());
        };
        const headers = parseRow(lines[i]);
        i += 2; // skip header + separator
        const rows = [];
        while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
          rows.push(parseRow(lines[i]));
          i++;
        }

        const wrap = document.createElement('div');
        wrap.className = 'md-table-wrap';
        const tbl = document.createElement('table');
        tbl.className = 'md-table';
        const thead = document.createElement('thead');
        const trH = document.createElement('tr');
        headers.forEach((h) => {
          const th = document.createElement('th');
          th.innerHTML = renderInlineMarkdown(h);
          trH.appendChild(th);
        });
        thead.appendChild(trH);
        tbl.appendChild(thead);

        const tbody = document.createElement('tbody');
        rows.forEach((r) => {
          const tr = document.createElement('tr');
          headers.forEach((_, colIdx) => {
            const td = document.createElement('td');
            td.innerHTML = renderInlineMarkdown(r[colIdx] || '');
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        container.appendChild(wrap);
        continue;
      }

      // 5. Blockquote
      if (trimmed.startsWith('>')) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith('>')) {
          qLines.push(lines[i].trim().replace(/^>+\s?/, ''));
          i++;
        }
        const bq = document.createElement('div');
        bq.className = 'md-blockquote';
        bq.innerHTML = qLines.map(renderInlineMarkdown).join('<br/>');
        container.appendChild(bq);
        continue;
      }

      // 6. Task Checkbox Item (- [ ] / - [x])
      const taskMatch = line.match(/^(\s*)([-*+•])\s+\[([ xX])\]\s+(.*)$/);
      if (taskMatch) {
        const lineIndex = i;
        const indentSpaces = taskMatch[1].replace(/\t/g, '  ').length;
        const depth = Math.min(5, Math.floor(indentSpaces / 2));
        const checked = taskMatch[3].toLowerCase() === 'x';
        const bodyText = taskMatch[4];

        const row = document.createElement('div');
        row.className = 'md-task-row';
        if (depth > 0) row.style.paddingLeft = (depth * 18) + 'px';

        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'md-task-checkbox';
        cb.checked = checked;
        cb.disabled = Boolean(isTrashed);
        cb.addEventListener('change', (e) => {
          e.stopPropagation();
          toggleTaskLine(memoId, lineIndex);
        });

        const span = document.createElement('span');
        span.className = 'md-task-text' + (checked ? ' checked' : '');
        span.innerHTML = renderInlineMarkdown(bodyText);

        row.appendChild(cb);
        row.appendChild(span);
        container.appendChild(row);
        i++;
        continue;
      }

      // 7. Bullet or Ordered List Item
      const bulletMatch = line.match(/^(\s*)([-*+•]|\d+\.)\s+(.+)$/);
      if (bulletMatch) {
        const indentSpaces = bulletMatch[1].replace(/\t/g, '  ').length;
        const depth = Math.min(5, Math.floor(indentSpaces / 2));
        const rawMarker = bulletMatch[2];
        const isNumbered = /^\d+\.$/.test(rawMarker);

        const row = document.createElement('div');
        row.className = 'md-list-row';
        if (depth > 0) row.style.paddingLeft = (depth * 18) + 'px';

        const marker = document.createElement('span');
        marker.className = 'md-bullet-marker';
        marker.textContent = isNumbered ? rawMarker : (depth === 0 ? '•' : (depth === 1 ? '◦' : '▪'));

        const body = document.createElement('div');
        body.style.flex = '1';
        body.innerHTML = renderInlineMarkdown(bulletMatch[3]);

        row.appendChild(marker);
        row.appendChild(body);
        container.appendChild(row);
        i++;
        continue;
      }

      // 8. Standard Paragraph
      const p = document.createElement('p');
      p.innerHTML = renderInlineMarkdown(line);
      container.appendChild(p);
      i++;
    }
  }

  function toggleTaskLine(memoId, lineIndex) {
    const memo = state.memos.find((m) => m.id === memoId);
    if (!memo || memo.isTrashed) return;
    const lines = (memo.content || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    if (lineIndex < 0 || lineIndex >= lines.length) return;

    const cur = lines[lineIndex];
    const updated = cur.replace(/\[([ xX])\]/, (_, ch) => (ch.toLowerCase() === 'x' ? '[ ]' : '[x]'));
    if (updated === cur) return;
    lines[lineIndex] = updated;
    memo.content = lines.join('\n');
    memo.updatedAt = new Date().toISOString();
    schedulePersistAndSync([], [memo.id]);
    renderDetailPane(true);
    renderMemoList();
  }

  // --- Mutations ---
  function createNewMemo() {
    let folderId = null;
    if (state.selectedFilter.startsWith('folder:')) {
      folderId = state.selectedFilter.slice(7);
    }
    const now = new Date().toISOString();
    const memo = {
      id: newUUID(),
      title: '',
      content: '',
      folderId: folderId,
      theme: 'yellow',
      isStarred: state.selectedFilter === 'starred',
      isTrashed: false,
      fontSize: 15.0,
      kind: 'note',
      linkedMemoId: null,
      mindMapData: null,
      slideDeckData: null,
      createdAt: now,
      updatedAt: now
    };
    state.memos.unshift(memo);
    if (state.selectedFilter === 'trash') {
      state.selectedFilter = folderId ? ('folder:' + folderId) : 'all';
    }
    state.selectedMemoId = memo.id;
    state.activeRawMemoId = memo.id;
    state.mobileView = 'detail';
    schedulePersistAndSync([], [memo.id]);
    renderAll(false);
    setTimeout(() => {
      const titleInput = document.getElementById('memo-title-input');
      if (titleInput) titleInput.focus();
    }, 60);
  }

  function createFolderPrompt(parentId) {
    const label = parentId ? '하위 폴더 이름을 입력하세요:' : '새 폴더 이름을 입력하세요:';
    const name = window.prompt(label, '새 폴더');
    if (!name || !name.trim()) return;
    const now = new Date().toISOString();
    const siblings = getChildFolders(parentId);
    const folder = {
      id: newUUID(),
      name: name.trim(),
      parentId: parentId || null,
      sortOrder: siblings.length * 10,
      createdAt: now,
      updatedAt: now
    };
    state.folders.push(folder);
    if (parentId) state.expandedFolders[parentId] = true;
    state.selectedFilter = 'folder:' + folder.id;
    schedulePersistAndSync([folder.id], []);
    renderAll(false);
    showToast('📁 "' + folder.name + '" 폴더가 생성되었습니다.');
  }

  function renameFolderPrompt(folder) {
    const next = window.prompt('변경할 폴더 이름을 입력하세요:', folder.name);
    if (!next || !next.trim() || next.trim() === folder.name) return;
    folder.name = next.trim();
    folder.updatedAt = new Date().toISOString();
    schedulePersistAndSync([folder.id], []);
    renderAll(true);
  }

  function deleteFolderWithMemosToTrash(folder) {
    const allIds = getAllDescendantFolderIds(folder.id);
    const now = new Date().toISOString();
    const touchedMemos = [];

    state.memos.forEach((m) => {
      if (m.folderId && allIds.has(m.folderId.toLowerCase())) {
        m.folderId = null;
        m.isTrashed = true;
        m.updatedAt = now;
        touchedMemos.push(m.id);
      }
    });

    allIds.forEach((fid) => {
      delete state.sync.dirtyFolders[fid];
      state.sync.deletedFolders[fid] = now;
    });
    state.folders = state.folders.filter((f) => !allIds.has(f.id.toLowerCase()));
    if (state.selectedFilter.startsWith('folder:') && allIds.has(state.selectedFilter.slice(7).toLowerCase())) {
      state.selectedFilter = 'all';
    }
    schedulePersistAndSync([], touchedMemos);
    renderAll(false);
    showToast('폴더를 삭제하고 내부 메모는 휴지통으로 이동했습니다.');
  }

  function permanentDeleteMemo(memoId) {
    const id = memoId.toLowerCase();
    const now = new Date().toISOString();
    state.memos = state.memos.filter((m) => m.id.toLowerCase() !== id);
    delete state.sync.dirtyMemos[id];
    state.sync.deletedMemos[id] = now;
    if (state.selectedMemoId && state.selectedMemoId.toLowerCase() === id) {
      state.selectedMemoId = null;
      state.mobileView = 'list';
    }
    persistDataNow();
    persistSyncNow();
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast('영구 삭제되었습니다.');
  }

  // --- Browser Forced-Dark Detection & Portrait Orientation Shield ---
  function isSamsungInternet() {
    return /SamsungBrowser/i.test(navigator.userAgent || '');
  }

  function probeBrowserForcedDark() {
    try {
      const svgNs = PLAIN_SCHEME + 'www.w3.org/2000/svg';
      const svg = '<svg width="2" height="2" xmlns="' + svgNs + '"><rect width="2" height="2" fill="#ffffff"/></svg>';
      const img = new Image();
      img.onload = function () {
        try {
          const c = document.createElement('canvas');
          c.width = 2;
          c.height = 2;
          const ctx = c.getContext('2d');
          ctx.drawImage(img, 0, 0);
          const d = ctx.getImageData(0, 0, 1, 1).data;
          const darkened = (d[0] < 235 || d[1] < 235 || d[2] < 235) && d[3] > 200;
          if (darkened && !state.detectedBrowserForceDark) {
            state.detectedBrowserForceDark = true;
            applyTheme();
          }
        } catch (_) {}
      };
      img.src = 'data:image/svg+xml;base64,' + btoa(svg);
    } catch (_) {}
  }

  function isForceDarkShieldEffective() {
    if (state.theme === 'dark') return false;
    if (state.forceDarkShield === 'on') return true;
    if (state.forceDarkShield === 'off') return false;
    // auto: active whenever SVG canvas probe detected browser darkening OR on Samsung Internet
    return Boolean(state.detectedBrowserForceDark || isSamsungInternet());
  }

  function toggleForceDarkShield() {
    const currentlyOn = isForceDarkShieldEffective();
    state.forceDarkShield = currentlyOn ? 'off' : 'on';
    persistUINow();
    applyTheme();
    showToast(state.forceDarkShield === 'on'
      ? '🔆 브라우저 강제다크 역보정을 켰습니다 (순백색 밝은 모드).'
      : '🔆 브라우저 강제다크 역보정을 껐습니다 (표준 라이트 CSS).');
  }

  function isPhoneDevice() {
    const sw = (window.screen && window.screen.width) || window.innerWidth;
    const sh = (window.screen && window.screen.height) || window.innerHeight;
    return Math.min(sw, sh) <= 640;
  }

  function isMobileLayout() {
    return Boolean((state.portraitLock && isPhoneDevice()) || window.innerWidth < 820 || window.innerHeight <= 580);
  }

  function applyOrientationLock() {
    const shell = document.getElementById('portrait-lock-shell');
    const lockBtn = document.getElementById('btn-toggle-portrait-lock');
    if (lockBtn) {
      lockBtn.textContent = state.portraitLock ? '🔒 세로 고정: 켜짐' : '🔓 세로 고정: 해제됨 (가로 허용)';
      lockBtn.classList.toggle('active', Boolean(state.portraitLock));
    }
    if (!shell) return;
    shell.classList.remove('counter-rot-ccw', 'counter-rot-cw');

    if (state.portraitLock && isPhoneDevice()) {
      if (window.screen && window.screen.orientation && typeof window.screen.orientation.lock === 'function') {
        window.screen.orientation.lock('portrait').catch(() => {});
      } else if (window.screen && window.screen.orientation && typeof window.screen.orientation.unlock === 'function' && !state.portraitLock) {
        try { window.screen.orientation.unlock(); } catch (_) {}
      }

      let rawAngle = 0;
      let orientType = '';
      if (window.screen && window.screen.orientation) {
        orientType = String(window.screen.orientation.type || '');
        if (typeof window.screen.orientation.angle === 'number') rawAngle = window.screen.orientation.angle;
      } else if (typeof window.orientation === 'number') {
        rawAngle = window.orientation;
      }
      const normAngle = ((rawAngle % 360) + 360) % 360;

      if (normAngle === 90 || orientType === 'landscape-primary') {
        shell.classList.add('counter-rot-ccw');
      } else if (normAngle === 270 || orientType === 'landscape-secondary') {
        shell.classList.add('counter-rot-cw');
      }
    } else if (window.screen && window.screen.orientation && typeof window.screen.orientation.unlock === 'function') {
      try { window.screen.orientation.unlock(); } catch (_) {}
    }
  }

  function togglePortraitLock() {
    state.portraitLock = !state.portraitLock;
    persistUINow();
    applyOrientationLock();
    renderDetailPane(true);
    showToast(state.portraitLock
      ? '🔒 세로 화면 고정이 켜졌습니다. 폰을 눕혀도 세로로 유지됩니다.'
      : '🔓 세로 화면 고정이 해제되어 가로 회전을 허용합니다.');
  }

  // --- Rendering ---
  function applyTheme() {
    const isDark = state.theme === 'dark';
    const shieldOn = !isDark && isForceDarkShieldEffective();
    document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
    document.documentElement.setAttribute('data-force-dark-shield', shieldOn ? 'on' : 'off');
    document.documentElement.style.colorScheme = isDark ? 'dark' : 'only light';
    const metaScheme = document.getElementById('meta-color-scheme');
    if (metaScheme) metaScheme.setAttribute('content', isDark ? 'dark' : 'only light');
    const metaTheme = document.getElementById('meta-theme-color');
    if (metaTheme) metaTheme.setAttribute('content', isDark ? '#0f1117' : '#ffffff');
    const btnLight = document.getElementById('btn-theme-light');
    const btnDark = document.getElementById('btn-theme-dark');
    if (btnLight) btnLight.classList.toggle('active', !isDark);
    if (btnDark) btnDark.classList.toggle('active', isDark);
    const topBtn = document.getElementById('btn-top-theme');
    if (topBtn) topBtn.textContent = isDark ? '🌙 다크' : '☀️ 밝음';

    const shieldBtn = document.getElementById('btn-toggle-force-dark-shield');
    if (shieldBtn) {
      shieldBtn.classList.toggle('hidden', isDark);
      shieldBtn.classList.toggle('active', shieldOn);
      shieldBtn.textContent = shieldOn ? '🔆 강제다크 역보정: 켜짐' : '🔆 강제다크 역보정: 꺼짐';
    }
    applyOrientationLock();
  }

  function setAppTheme(nextTheme) {
    const normalized = nextTheme === 'dark' ? 'dark' : 'light';
    state.theme = normalized;
    persistUINow();
    applyTheme();
    showToast(normalized === 'light' ? '☀️ 밝은 모드가 적용되었습니다.' : '🌙 다크 모드가 적용되었습니다.');
  }

  function renderSidebar() {
    const smartEl = document.getElementById('smart-filters');
    smartEl.innerHTML = '';
    const smartItems = [
      { id: 'all', icon: '📥', title: '전체 메모' },
      { id: 'starred', icon: '⭐', title: '중요 메모' },
      { id: 'uncategorized', icon: '📄', title: '미분류' },
      { id: 'trash', icon: '🗑️', title: '휴지통' }
    ];

    smartItems.forEach((item) => {
      const row = document.createElement('div');
      row.className = 'nav-row' + (state.selectedFilter === item.id ? ' active' : '');
      const count = getMemoCountForFilter(item.id);
      row.innerHTML =
        '<span>' + item.icon + '</span>' +
        '<span class="nav-title">' + escapeHtml(item.title) + '</span>' +
        (count > 0 ? '<span class="nav-count">' + count + '</span>' : '');
      row.addEventListener('click', () => {
        state.selectedFilter = item.id;
        state.mobileView = 'list';
        closeDrawer();
        renderAll(false);
      });
      smartEl.appendChild(row);
    });

    const validFolderIdSet = new Set(state.folders.map((f) => f.id));
    Object.keys(state.selectedFolderIds).forEach((id) => {
      if (!validFolderIdSet.has(id)) delete state.selectedFolderIds[id];
    });
    const selectedFolderCount = Object.keys(state.selectedFolderIds).length;
    const toggleFolderSelBtn = document.getElementById('btn-toggle-folder-select');
    const folderSelBar = document.getElementById('folder-select-bar');
    if (toggleFolderSelBtn) {
      toggleFolderSelBtn.classList.toggle('active', Boolean(state.isFolderSelectMode));
      toggleFolderSelBtn.textContent = state.isFolderSelectMode ? '✓ 선택 중' : '📂 이동·선택';
    }
    if (folderSelBar) {
      folderSelBar.classList.toggle('hidden', !state.isFolderSelectMode);
      const fCnt = document.getElementById('folder-select-count');
      if (fCnt) fCnt.textContent = selectedFolderCount + '개 폴더 선택됨';
      const fMoveBtn = document.getElementById('btn-move-selected-folders');
      if (fMoveBtn) fMoveBtn.disabled = selectedFolderCount < 1;
    }

    const treeEl = document.getElementById('folder-tree');
    treeEl.innerHTML = '';
    const roots = getChildFolders(null);
    if (!roots.length) {
      const hint = document.createElement('div');
      hint.style.fontSize = '12px';
      hint.style.color = 'var(--text-muted)';
      hint.style.padding = '8px 10px';
      hint.textContent = '폴더가 없습니다. [+ 새 폴더]를 눌러 추가하세요.';
      treeEl.appendChild(hint);
    } else {
      const renderNode = (folder, depth) => {
        const children = getChildFolders(folder.id);
        const isExpanded = state.expandedFolders[folder.id] !== false;
        const filterKey = 'folder:' + folder.id;
        const isChecked = Boolean(state.selectedFolderIds[folder.id]);
        const isActive = !state.isFolderSelectMode && state.selectedFilter === filterKey;

        const row = document.createElement('div');
        row.className = 'nav-row' +
          (isActive ? ' active' : '') +
          (state.isFolderSelectMode && isChecked ? ' folder-checked' : '');
        row.style.paddingLeft = (10 + depth * 14) + 'px';

        const chev = document.createElement('button');
        chev.type = 'button';
        chev.className = 'folder-chevron';
        chev.textContent = children.length ? (isExpanded ? '▾' : '▸') : '';
        chev.addEventListener('click', (e) => {
          e.stopPropagation();
          if (!children.length) return;
          state.expandedFolders[folder.id] = !isExpanded;
          persistUINow();
          renderSidebar();
        });
        row.appendChild(chev);

        if (state.isFolderSelectMode) {
          const checkDot = document.createElement('span');
          checkDot.className = 'folder-check-dot' + (isChecked ? ' checked' : '');
          checkDot.textContent = '✓';
          row.appendChild(checkDot);
        }

        const iconSpan = document.createElement('span');
        iconSpan.textContent = '📁';

        const titleSpan = document.createElement('span');
        titleSpan.className = 'nav-title';
        titleSpan.textContent = folder.name;

        const count = getMemoCountForFilter(filterKey);
        row.appendChild(iconSpan);
        row.appendChild(titleSpan);
        if (count > 0) {
          const cnt = document.createElement('span');
          cnt.className = 'nav-count';
          cnt.textContent = String(count);
          row.appendChild(cnt);
        }

        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'folder-more-btn';
        moreBtn.textContent = '⋯';
        moreBtn.title = '폴더 이동 · 순서 · 관리';
        moreBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          openFolderManageSheet(folder);
        });
        row.appendChild(moreBtn);

        // Long-press on folder row opens Folder Move/Manage menu directly
        let fPressTimer = null;
        let fStartX = 0;
        let fStartY = 0;
        let fLongPressed = false;
        row.addEventListener('touchstart', (e) => {
          if (state.isFolderSelectMode || !e.touches || e.touches.length !== 1) return;
          fStartX = e.touches[0].clientX;
          fStartY = e.touches[0].clientY;
          fLongPressed = false;
          fPressTimer = setTimeout(() => {
            fLongPressed = true;
            if (navigator.vibrate) { try { navigator.vibrate(18); } catch (_) {} }
            openFolderManageSheet(folder);
          }, 430);
        }, { passive: true });
        row.addEventListener('touchmove', (e) => {
          if (!fPressTimer || !e.touches || !e.touches.length) return;
          if (Math.hypot(e.touches[0].clientX - fStartX, e.touches[0].clientY - fStartY) > 10) {
            clearTimeout(fPressTimer);
            fPressTimer = null;
          }
        }, { passive: true });
        row.addEventListener('touchend', () => { if (fPressTimer) { clearTimeout(fPressTimer); fPressTimer = null; } });
        row.addEventListener('touchcancel', () => { if (fPressTimer) { clearTimeout(fPressTimer); fPressTimer = null; } });

        row.addEventListener('click', (e) => {
          if (fLongPressed) {
            fLongPressed = false;
            e.preventDefault();
            return;
          }
          if (state.isFolderSelectMode) {
            if (state.selectedFolderIds[folder.id]) delete state.selectedFolderIds[folder.id];
            else state.selectedFolderIds[folder.id] = true;
            renderSidebar();
            return;
          }
          state.selectedFilter = filterKey;
          state.mobileView = 'list';
          closeDrawer();
          renderAll(false);
        });

        treeEl.appendChild(row);
        if (children.length && isExpanded) {
          children.forEach((child) => renderNode(child, depth + 1));
        }
      };

      roots.forEach((f) => renderNode(f, 0));
    }
  }

  function renderMemoList() {
    const titleEl = document.getElementById('current-filter-title');
    const breadEl = document.getElementById('current-folder-breadcrumb');
    const subBar = document.getElementById('subfolder-bar');
    subBar.innerHTML = '';
    subBar.classList.add('hidden');
    breadEl.classList.add('hidden');

    if (state.selectedFilter === 'all') titleEl.textContent = '전체 메모';
    else if (state.selectedFilter === 'starred') titleEl.textContent = '중요 메모';
    else if (state.selectedFilter === 'uncategorized') titleEl.textContent = '미분류 메모';
    else if (state.selectedFilter === 'trash') titleEl.textContent = '휴지통';
    else if (state.selectedFilter.startsWith('folder:')) {
      const fid = state.selectedFilter.slice(7);
      const folder = getFolder(fid);
      titleEl.textContent = folder ? folder.name : '폴더';
      if (folder && folder.parentId) {
        breadEl.textContent = getFolderBreadcrumb(folder.id);
        breadEl.classList.remove('hidden');
      }
      if (folder) {
        subBar.classList.remove('hidden');
        if (folder.parentId) {
          const upFolder = getFolder(folder.parentId);
          const upBtn = document.createElement('button');
          upBtn.type = 'button';
          upBtn.className = 'subfolder-pill';
          upBtn.textContent = '⬆️ ' + (upFolder ? upFolder.name : '상위 폴더');
          upBtn.addEventListener('click', () => {
            state.selectedFilter = upFolder ? ('folder:' + upFolder.id) : 'all';
            renderAll(false);
          });
          subBar.appendChild(upBtn);
        }
        const kids = getChildFolders(fid);
        kids.forEach((sub) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'subfolder-pill';
          btn.textContent = '📁 ' + sub.name;
          btn.addEventListener('click', () => {
            state.selectedFilter = 'folder:' + sub.id;
            renderAll(false);
          });
          subBar.appendChild(btn);
        });
        const managePill = document.createElement('button');
        managePill.type = 'button';
        managePill.className = 'subfolder-pill action-pill';
        managePill.textContent = '📂 폴더 이동·관리';
        managePill.addEventListener('click', () => openFolderManageSheet(folder));
        subBar.appendChild(managePill);
      }
    }

    // Quick filter chips
    const chipsWrap = document.getElementById('quick-filter-chips');
    chipsWrap.innerHTML = '';
    const chips = [
      { id: 'all', label: '전체' },
      { id: 'starred', label: '★ 중요' },
      { id: 'uncategorized', label: '미분류' },
      { id: 'trash', label: '휴지통' }
    ];
    chips.forEach((c) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'filter-chip' + (state.selectedFilter === c.id ? ' active' : '');
      btn.textContent = c.label;
      btn.addEventListener('click', () => {
        state.selectedFilter = c.id;
        renderAll(false);
      });
      chipsWrap.appendChild(btn);
    });

    const sortBtn = document.getElementById('btn-cycle-sort');
    sortBtn.textContent = SORT_MODES[state.sortIndex].label;

    const memos = getFilteredMemos();
    const visibleIdSet = new Set(memos.map((m) => m.id));
    Object.keys(state.multiSelectedIds).forEach((id) => {
      if (!visibleIdSet.has(id)) delete state.multiSelectedIds[id];
    });
    const selectedCount = Object.keys(state.multiSelectedIds).length;
    const isTrashView = state.selectedFilter === 'trash';

    const enterMsBtn = document.getElementById('btn-enter-multiselect');
    const msTopBar = document.getElementById('multiselect-top-bar');
    const msDock = document.getElementById('multiselect-action-dock');
    const fabBtn = document.getElementById('fab-new-memo');

    if (enterMsBtn) {
      enterMsBtn.classList.toggle('active', Boolean(state.isMultiSelectMode));
      enterMsBtn.textContent = state.isMultiSelectMode ? '✓ 선택 중' : '☑ 선택';
    }
    if (msTopBar) {
      msTopBar.classList.toggle('hidden', !state.isMultiSelectMode);
      const countLbl = document.getElementById('multiselect-count-label');
      if (countLbl) countLbl.textContent = selectedCount + '개 선택됨';
      const selAllBtn = document.getElementById('btn-select-all-memos');
      if (selAllBtn) {
        const allSelected = memos.length > 0 && selectedCount === memos.length;
        selAllBtn.textContent = allSelected ? '전체 해제' : ('전체 선택 (' + memos.length + ')');
      }
    }
    if (msDock) {
      msDock.classList.toggle('hidden', !state.isMultiSelectMode);
      const btnMerge = document.getElementById('btn-ms-merge');
      const btnSummary = document.getElementById('btn-ms-summary');
      const btnMove = document.getElementById('btn-ms-move');
      const btnDelete = document.getElementById('btn-ms-delete');
      const moveIcon = document.getElementById('ms-move-icon');
      const moveLbl = document.getElementById('ms-move-label');
      const delLbl = document.getElementById('ms-delete-label');
      if (btnMerge) btnMerge.disabled = isTrashView || selectedCount < 2;
      if (btnSummary) btnSummary.disabled = isTrashView || selectedCount < 1;
      if (btnMove) btnMove.disabled = selectedCount < 1;
      if (btnDelete) btnDelete.disabled = selectedCount < 1;
      if (moveIcon) moveIcon.textContent = isTrashView ? '↩️' : '📁';
      if (moveLbl) moveLbl.textContent = isTrashView ? '일괄 복원' : '폴더 이동';
      if (delLbl) delLbl.textContent = isTrashView ? '영구 삭제' : ('일괄 삭제' + (selectedCount > 0 ? ' (' + selectedCount + ')' : ''));
    }
    if (fabBtn) {
      fabBtn.classList.toggle('hidden', Boolean(state.isMultiSelectMode));
    }

    const listEl = document.getElementById('memo-list-container');
    listEl.classList.toggle('with-ms-dock', Boolean(state.isMultiSelectMode));
    listEl.innerHTML = '';

    if (!memos.length) {
      const empty = document.createElement('div');
      empty.className = 'detail-empty-state';
      empty.innerHTML =
        '<div class="empty-icon">' + (state.selectedFilter === 'trash' ? '🗑️' : '✨') + '</div>' +
        '<div class="empty-title">' + (state.searchQuery ? '검색 결과가 없습니다' : '메모가 없습니다') + '</div>' +
        '<div class="empty-sub">' +
        (isSyncConfigured()
          ? '우측 하단 [＋ 새 메모] 버튼으로 작성하면 Mac에도 실시간 반영됩니다.'
          : '상단 [연결 필요] 버튼을 누르거나 Mac GDMemo의 QR 코드를 스캔하면 맥 메모가 즉시 동기화됩니다.') +
        '</div>';
      listEl.appendChild(empty);
      return;
    }

    memos.forEach((memo) => {
      const isChecked = Boolean(state.multiSelectedIds[memo.id]);
      const card = document.createElement('div');
      card.className = 'memo-card' +
        (!state.isMultiSelectMode && state.selectedMemoId === memo.id ? ' selected' : '') +
        (state.isMultiSelectMode && isChecked ? ' multi-checked' : '');

      const bar = document.createElement('div');
      bar.className = 'memo-theme-bar';
      bar.style.background = getThemeColor(memo.theme);

      let checkWrap = null;
      if (state.isMultiSelectMode) {
        checkWrap = document.createElement('div');
        checkWrap.className = 'memo-select-wrap';
        const circle = document.createElement('span');
        circle.className = 'memo-select-check' + (isChecked ? ' checked' : '');
        circle.textContent = '✓';
        checkWrap.appendChild(circle);
      }

      const body = document.createElement('div');
      body.className = 'memo-card-body';

      const titleRow = document.createElement('div');
      titleRow.className = 'memo-card-title-row';

      if (memo.isStarred) {
        const star = document.createElement('span');
        star.className = 'memo-star-icon';
        star.textContent = '★';
        titleRow.appendChild(star);
      }

      if (memo.kind && KIND_BADGES[memo.kind]) {
        const badge = document.createElement('span');
        badge.className = 'kind-badge ' + memo.kind;
        badge.textContent = KIND_BADGES[memo.kind];
        titleRow.appendChild(badge);
      }

      const activeQueryTrimmed = (state.searchQuery || '').trim();
      const title = document.createElement('div');
      title.className = 'memo-card-title';
      if (activeQueryTrimmed) {
        title.innerHTML = highlightEscapedTextHtml(getDisplayTitle(memo), activeQueryTrimmed);
      } else {
        title.textContent = getDisplayTitle(memo);
      }
      titleRow.appendChild(title);

      if (!state.isMultiSelectMode) {
        const cardMenuBtn = document.createElement('button');
        cardMenuBtn.type = 'button';
        cardMenuBtn.className = 'memo-card-more-btn';
        cardMenuBtn.textContent = '⋯';
        cardMenuBtn.title = '폴더 이동 · 메모 메뉴';
        cardMenuBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          openMemoOptionsSheet(memo);
        });
        titleRow.appendChild(cardMenuBtn);
      }

      const snippet = document.createElement('div');
      snippet.className = 'memo-card-snippet';
      if (activeQueryTrimmed) {
        snippet.innerHTML = highlightEscapedTextHtml(getSearchContextSnippet(memo, activeQueryTrimmed), activeQueryTrimmed);
      } else {
        snippet.textContent = getPreviewSnippet(memo);
      }

      const hitCount = activeQueryTrimmed ? countMemoOccurrences(memo, activeQueryTrimmed) : 0;
      const meta = document.createElement('div');
      meta.className = 'memo-card-meta';
      meta.innerHTML =
        '<span class="memo-card-folder">📁 ' + escapeHtml(getFolderBreadcrumb(memo.folderId)) + '</span>' +
        '<span style="display:inline-flex;align-items:center;gap:6px;">' +
          (hitCount > 0 ? '<span class="memo-hit-pill">' + hitCount + '곳 일치</span>' : '') +
          '<span>' + escapeHtml(formatShortDate(memo.updatedAt)) + '</span>' +
        '</span>';

      body.appendChild(titleRow);
      body.appendChild(snippet);
      body.appendChild(meta);

      card.appendChild(bar);
      if (checkWrap) card.appendChild(checkWrap);
      card.appendChild(body);

      // Long-press on mobile enters multi-select mode directly like Galaxy One UI
      let pressTimer = null;
      let startX = 0;
      let startY = 0;
      let longPressed = false;
      card.addEventListener('touchstart', (e) => {
        if (state.isMultiSelectMode || !e.touches || e.touches.length !== 1) return;
        startX = e.touches[0].clientX;
        startY = e.touches[0].clientY;
        longPressed = false;
        pressTimer = setTimeout(() => {
          longPressed = true;
          state.isMultiSelectMode = true;
          state.multiSelectedIds[memo.id] = true;
          if (navigator.vibrate) { try { navigator.vibrate(18); } catch (_) {} }
          renderMemoList();
        }, 430);
      }, { passive: true });
      card.addEventListener('touchmove', (e) => {
        if (!pressTimer || !e.touches || !e.touches.length) return;
        if (Math.hypot(e.touches[0].clientX - startX, e.touches[0].clientY - startY) > 10) {
          clearTimeout(pressTimer);
          pressTimer = null;
        }
      }, { passive: true });
      card.addEventListener('touchend', () => {
        if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; }
      });
      card.addEventListener('touchcancel', () => {
        if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; }
      });

      card.addEventListener('click', (e) => {
        if (longPressed) {
          longPressed = false;
          e.preventDefault();
          return;
        }
        if (state.isMultiSelectMode) {
          if (state.multiSelectedIds[memo.id]) delete state.multiSelectedIds[memo.id];
          else state.multiSelectedIds[memo.id] = true;
          renderMemoList();
          return;
        }
        if (state.selectedMemoId !== memo.id) {
          state.activeRawMemoId = null;
        }
        state.selectedMemoId = memo.id;
        state.mobileView = 'detail';
        renderAll(false);
      });

      listEl.appendChild(card);
    });
  }

  // --- Multi-Select Bulk Actions (Delete / Move / Merge / Combined Summary) ---
  function getSelectedMultiMemos() {
    const visible = getFilteredMemos();
    return visible.filter((m) => Boolean(state.multiSelectedIds[m.id]));
  }

  function exitMultiSelectMode() {
    state.isMultiSelectMode = false;
    state.multiSelectedIds = {};
    renderMemoList();
  }

  function toggleMultiSelectMode() {
    if (state.isMultiSelectMode) {
      exitMultiSelectMode();
    } else {
      state.isMultiSelectMode = true;
      state.multiSelectedIds = {};
      renderMemoList();
    }
  }

  function toggleSelectAllVisibleMemos() {
    const memos = getFilteredMemos();
    if (!memos.length) return;
    const selectedCount = memos.filter((m) => Boolean(state.multiSelectedIds[m.id])).length;
    if (selectedCount === memos.length) {
      state.multiSelectedIds = {};
    } else {
      memos.forEach((m) => { state.multiSelectedIds[m.id] = true; });
    }
    renderMemoList();
  }

  function bulkDeleteSelectedMemos() {
    const selected = getSelectedMultiMemos();
    if (!selected.length) return;
    const now = new Date().toISOString();

    if (state.selectedFilter === 'trash') {
      if (!window.confirm('선택한 ' + selected.length + '개 메모를 완전히 영구 삭제하시겠습니까? (복원 불가)')) return;
      const delSet = new Set(selected.map((m) => m.id.toLowerCase()));
      state.memos = state.memos.filter((m) => !delSet.has(m.id.toLowerCase()));
      delSet.forEach((id) => {
        delete state.sync.dirtyMemos[id];
        state.sync.deletedMemos[id] = now;
      });
      if (state.selectedMemoId && delSet.has(state.selectedMemoId.toLowerCase())) {
        state.selectedMemoId = null;
      }
      state.isMultiSelectMode = false;
      state.multiSelectedIds = {};
      persistDataNow();
      persistSyncNow();
      if (isSyncConfigured()) syncWithSupabase(false);
      renderAll(false);
      showToast('🗑️ ' + selected.length + '개 메모가 영구 삭제되었습니다.');
      return;
    }

    const touchedIds = [];
    selected.forEach((m) => {
      m.isTrashed = true;
      m.updatedAt = now;
      touchedIds.push(m.id);
      if (state.selectedMemoId === m.id) state.selectedMemoId = null;
    });
    state.isMultiSelectMode = false;
    state.multiSelectedIds = {};
    schedulePersistAndSync([], touchedIds);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast('🗑️ ' + touchedIds.length + '개 메모를 휴지통으로 이동했습니다.');
  }

  function openBulkMoveOrRestoreAction() {
    const selected = getSelectedMultiMemos();
    if (!selected.length) return;
    const now = new Date().toISOString();

    if (state.selectedFilter === 'trash') {
      const ids = [];
      selected.forEach((m) => {
        m.isTrashed = false;
        m.updatedAt = now;
        ids.push(m.id);
      });
      state.isMultiSelectMode = false;
      state.multiSelectedIds = {};
      schedulePersistAndSync([], ids);
      if (isSyncConfigured()) syncWithSupabase(false);
      renderAll(false);
      showToast('↩️ ' + ids.length + '개 메모를 복원했습니다.');
      return;
    }

    openSheet('📁 ' + selected.length + '개 메모 일괄 폴더 이동', (body) => {
      const moveAllTo = (targetFolderId, label) => {
        const tNow = new Date().toISOString();
        const ids = [];
        selected.forEach((m) => {
          m.folderId = targetFolderId;
          m.isTrashed = false;
          m.updatedAt = tNow;
          ids.push(m.id);
        });
        state.isMultiSelectMode = false;
        state.multiSelectedIds = {};
        schedulePersistAndSync([], ids);
        if (isSyncConfigured()) syncWithSupabase(false);
        renderAll(false);
        showToast('📁 ' + ids.length + '개 메모를 "' + label + '"(으)로 이동했습니다.');
      };

      addSheetButton(body, '📄 미분류', '', false, () => moveAllTo(null, '미분류'));
      flattenFolders(null, 0).forEach((item) => {
        const prefix = item.depth > 0 ? '　'.repeat(item.depth) + '↳ ' : '';
        addSheetButton(body, prefix + '📁 ' + item.folder.name, '', false, () => moveAllTo(item.folder.id, item.folder.name));
      });
    });
  }

  function executeBulkMergeMemos(selected, trashOriginals) {
    if (!selected || selected.length < 2) return;
    const firstTitle = getDisplayTitle(selected[0]).replace(/^\[(통합|통합 요약|슬라이드|마인드맵)\]\s*/, '').trim();
    const mergedTitle = '[통합] ' + firstTitle + ' 외 ' + (selected.length - 1) + '건';
    const targetFolderId = selected[0].folderId || (state.selectedFilter.startsWith('folder:') ? state.selectedFilter.slice(7) : null);
    const now = new Date().toISOString();

    const tocLines = selected.map((m, i) => (i + 1) + '. **' + getDisplayTitle(m) + '** (' + formatShortDate(m.updatedAt) + ')');
    const sectionBlocks = selected.map((m, i) => {
      const cleanBody = (m.content || '').trim() || '*(내용 없음)*';
      return '## ' + (i + 1) + '. ' + getDisplayTitle(m) + '\n\n' + cleanBody;
    });

    const mergedContent =
      '# ' + mergedTitle + '\n\n' +
      '> 총 ' + selected.length + '개의 메모를 하나로 통합한 문서입니다.\n\n' +
      '### 목차\n' + tocLines.join('\n') + '\n\n' +
      sectionBlocks.join('\n\n');

    const created = {
      id: newUUID(),
      title: mergedTitle,
      content: mergedContent,
      folderId: targetFolderId,
      theme: selected[0].theme || 'blue',
      isStarred: selected.some((m) => m.isStarred),
      isTrashed: false,
      fontSize: 14.0,
      kind: 'note',
      linkedMemoId: selected[0].id,
      mindMapData: null,
      slideDeckData: null,
      createdAt: now,
      updatedAt: now
    };

    const dirtyIds = [created.id];
    if (trashOriginals) {
      selected.forEach((m) => {
        m.isTrashed = true;
        m.updatedAt = now;
        dirtyIds.push(m.id);
      });
    }

    state.memos.unshift(created);
    state.selectedMemoId = created.id;
    state.isMultiSelectMode = false;
    state.multiSelectedIds = {};
    if (isMobileLayout()) state.mobileView = 'detail';
    schedulePersistAndSync([], dirtyIds);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast(trashOriginals
      ? ('🔗 ' + selected.length + '개 메모를 통합하고 원본은 휴지통으로 정리했습니다.')
      : ('🔗 ' + selected.length + '개 메모가 하나로 통합되었습니다!'));
  }

  function openBulkMergeSheet() {
    const selected = getSelectedMultiMemos();
    if (selected.length < 2) {
      showToast('메모 통합은 2개 이상 선택해 주세요.');
      return;
    }
    openSheet('🔗 ' + selected.length + '개 메모 통합', (body) => {
      const hint = document.createElement('p');
      hint.className = 'hint-box';
      hint.style.marginBottom = '10px';
      hint.textContent = '선택한 ' + selected.length + '개 메모를 현재 정렬 순서대로 목차와 함께 하나의 마크다운 문서로 합칩니다.';
      body.appendChild(hint);

      addSheetButton(body, '⚡ 하나의 메모로 즉시 통합 (원본 유지)', selected.length + '개 병합', false, () => {
        executeBulkMergeMemos(selected, false);
      });
      addSheetButton(body, '🧹 하나의 메모로 통합 후 원본은 휴지통 이동', '폴더 깔끔 정리', false, () => {
        executeBulkMergeMemos(selected, true);
      });
      addSheetButton(body, '📊 선택 메모 전체로 통합 슬라이드 덱 만들기', '1초 즉시 생성', false, () => {
        const firstTitle = getDisplayTitle(selected[0]).replace(/^\[(통합|통합 요약|슬라이드|마인드맵)\]\s*/, '').trim();
        const synthetic = {
          id: selected[0].id,
          title: firstTitle + ' 외 ' + (selected.length - 1) + '건 통합',
          folderId: selected[0].folderId || null,
          content: selected.map((m) => '## ' + getDisplayTitle(m) + '\n' + (m.content || '')).join('\n\n')
        };
        state.isMultiSelectMode = false;
        state.multiSelectedIds = {};
        triggerSlideDeckCreation(synthetic, false);
      });
    });
  }

  function buildInstantCombinedSummaryMarkdown(selected, summaryTitle) {
    const keyPointsByMemo = [];
    const allMetrics = [];
    const allActions = [];

    selected.forEach((m, idx) => {
      const mTitle = getDisplayTitle(m);
      const lines = (m.content || '').replace(/\r\n/g, '\n').split('\n');
      const highlights = [];

      lines.forEach((rawLine) => {
        const t = rawLine.trim();
        if (!t || /^```/.test(t) || /^---+$/.test(t) || /^<!--/.test(t)) return;
        if (/^#{2,3}\s+/.test(t) && highlights.length < 4) {
          const h = stripMarkdownForPreview(t.replace(/^#{2,3}\s+/, ''));
          if (h) highlights.push('**' + h + '**');
          return;
        }
        const stripped = t.replace(/^[-*•]\s+/, '').replace(/^\d+\.\s+/, '').replace(/^>\s*/, '').trim();
        const plain = stripped.replace(/\*\*/g, '').trim();
        if (!plain) return;

        if ((/^\[[ xX]\]\s+/.test(plain) || /^(실전\s*적용|실행|액션|체크|과제|할\s*일)\s*[:：]/.test(plain)) && allActions.length < 10) {
          allActions.push(plain.replace(/^\[[ xX]\]\s+/, '') + ' *(' + mTitle + ')*');
          return;
        }
        const kv = stripped.match(/^\*\*([^*]{1,22})\*\*\s*[:：]\s*(.+)$/);
        if (kv && /[0-9%$₩만억배초분시간일월년+]/.test(kv[2]) && allMetrics.length < 10) {
          allMetrics.push('- **' + kv[1].trim() + '**: ' + kv[2].replace(/\*\*/g, '').trim() + ' *(' + mTitle + ')*');
        }
        if (highlights.length < 4 && plain.length >= 8) {
          const clean = stripMarkdownForPreview(plain);
          if (clean) highlights.push(clean.length > 110 ? (clean.slice(0, 110).trim() + '…') : clean);
        }
      });

      if (!highlights.length) highlights.push('*(본문 요약 항목 없음)*');
      keyPointsByMemo.push('### ' + (idx + 1) + '. ' + mTitle + '\n' + highlights.map((h) => '- ' + h).join('\n'));
    });

    const out = [
      '# ' + summaryTitle,
      '',
      '> 총 **' + selected.length + '개 메모**의 핵심 요점과 실행 과제를 통합 정리한 브리핑입니다.',
      '',
      '## 📌 메모별 핵심 요약',
      keyPointsByMemo.join('\n\n')
    ];
    if (allMetrics.length > 0) {
      out.push('', '## 📊 주요 수치 및 핵심 지표', allMetrics.join('\n'));
    }
    if (allActions.length > 0) {
      out.push('', '## ✅ 통합 실행 체크리스트', allActions.map((a) => '- [ ] ' + a).join('\n'));
    }
    return out.join('\n');
  }

  function executeBulkCombinedSummary(selected, useMacAI) {
    if (!selected || !selected.length) return;
    if (useMacAI && !isSyncConfigured()) {
      showToast('⚠️ Mac AI 원격 명령을 쓰려면 먼저 상단 ☁️ 클라우드 동기화를 연결해 주세요.');
      return;
    }
    const firstTitle = getDisplayTitle(selected[0]).replace(/^\[(통합|통합 요약|슬라이드|마인드맵)\]\s*/, '').trim();
    const summaryTitle = selected.length > 1
      ? ('[통합 요약] ' + firstTitle + ' 외 ' + (selected.length - 1) + '건')
      : ('[핵심 요약] ' + firstTitle);
    const targetFolderId = selected[0].folderId || (state.selectedFilter.startsWith('folder:') ? state.selectedFilter.slice(7) : null);
    const now = new Date().toISOString();

    let bodyMd = buildInstantCombinedSummaryMarkdown(selected, summaryTitle);
    if (useMacAI) {
      const idList = selected.map((m) => m.id).join(',');
      bodyMd = '<!-- REMOTE_CMD:COMBINED_SUMMARY:' + idList + ' -->\n\n' + bodyMd;
    }

    const created = {
      id: newUUID(),
      title: summaryTitle,
      content: bodyMd,
      folderId: targetFolderId,
      theme: 'mint',
      isStarred: false,
      isTrashed: false,
      fontSize: 14.0,
      kind: 'aiSummary',
      linkedMemoId: selected[0].id,
      mindMapData: null,
      slideDeckData: null,
      createdAt: now,
      updatedAt: now
    };

    state.memos.unshift(created);
    state.selectedMemoId = created.id;
    state.isMultiSelectMode = false;
    state.multiSelectedIds = {};
    if (isMobileLayout()) state.mobileView = 'detail';
    schedulePersistAndSync([], [created.id]);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast(useMacAI
      ? ('🖥️ Mac GDMemo에 ' + selected.length + '개 메모 AI 통합 요약 명령을 보냈습니다!')
      : ('✨ ' + selected.length + '개 메모 통합 요약본이 생성되었습니다!'));
  }

  function openBulkSummarySheet() {
    const selected = getSelectedMultiMemos();
    if (!selected.length) return;
    openSheet('✨ ' + selected.length + '개 메모 통합 요약', (body) => {
      const hint = document.createElement('p');
      hint.className = 'hint-box';
      hint.style.marginBottom = '10px';
      hint.textContent = '선택한 ' + selected.length + '개 메모의 핵심 내용, 수치, 실행 항목을 추출해 하나의 통합 요약 리포트(플레이북)로 만듭니다.';
      body.appendChild(hint);

      addSheetButton(body, '⚡ 모바일에서 즉시 통합 요약본 만들기', '1초 완성 · 오프라인 가능', false, () => {
        executeBulkCombinedSummary(selected, false);
      });
      addSheetButton(body, '🖥️ Mac AI로 심층 통합 플레이북 요약 명령', 'Mac AI 정밀 합성', false, () => {
        executeBulkCombinedSummary(selected, true);
      });
    });
  }

  // --- Visual Studio Detection & Fallbacks (Slide Deck & Mind Map) ---
  function getVisualKind(memo) {
    if (!memo) return null;
    if (memo.kind === 'slideDeck' || (memo.slideDeckData && Array.isArray(memo.slideDeckData.slides) && memo.slideDeckData.slides.length > 0)) {
      return 'slideDeck';
    }
    if (memo.kind === 'mindMap' || (memo.mindMapData && memo.mindMapData.root) || state.adhocMindMapMemoIds[memo.id]) {
      return 'mindMap';
    }
    return null;
  }

  function getEffectiveTabFor(memo) {
    if (!memo) return 'markdown';
    if (state.activeRawMemoId === memo.id) return 'raw';
    const visualKind = getVisualKind(memo);
    const explicit = state.tabByMemo[memo.id];
    if (explicit === 'visual' && visualKind) return 'visual';
    if (explicit === 'markdown') return 'markdown';
    if (explicit === 'raw') return 'raw';
    if (visualKind) return 'visual';
    if (state.displayMode === 'raw') return 'raw';
    return Boolean((memo.content || '').trim()) ? 'markdown' : 'raw';
  }

  function isShowingMarkdownFor(memo) {
    return getEffectiveTabFor(memo) === 'markdown';
  }

  function formatSlideSeconds(sec) {
    if (typeof sec !== 'number' || !isFinite(sec) || sec < 0) return '';
    const total = Math.floor(sec);
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    const mm = String(m).padStart(2, '0');
    const ss = String(s).padStart(2, '0');
    return '[' + (h > 0 ? (String(h).padStart(2, '0') + ':' + mm + ':' + ss) : (mm + ':' + ss)) + ']';
  }

  function buildFallbackSlideDeck(memo) {
    const raw = (memo.content || '').replace(/\r\n/g, '\n');
    const lines = raw.split('\n');
    const slides = [];
    let cur = null;
    lines.forEach((line) => {
      const t = line.trim();
      const hMatch = t.match(/^##\s+(?:Slide\s*\d+\.?\s*)?(?:\[([^\]]+)\]\s*)?(.+)$/i);
      if (hMatch) {
        if (cur) slides.push(cur);
        cur = {
          id: newUUID(),
          slideNumber: slides.length + 1,
          categoryTag: hMatch[1] || '핵심 전략',
          headlineTitle: hMatch[2].replace(/\s*\[\d{2}:\d{2}(?::\d{2})?\]\s*$/, '').trim(),
          governingTakeaway: '',
          keyBullets: [],
          highlightMetrics: [],
          businessActionTip: ''
        };
        return;
      }
      if (!cur) return;
      const bMatch = t.match(/^[-*•]\s+(.+)$/);
      if (bMatch) {
        const body = bMatch[1].replace(/\*\*/g, '').trim();
        if (body.startsWith('핵심 결론:')) cur.governingTakeaway = body.slice(6).trim();
        else if (body.startsWith('실전 적용:')) cur.businessActionTip = body.slice(6).trim();
        else cur.keyBullets.push(body);
      }
    });
    if (cur) slides.push(cur);
    if (!slides.length) {
      const cleanLines = lines.map(stripMarkdownForPreview).filter(Boolean);
      slides.push({
        id: newUUID(),
        slideNumber: 1,
        categoryTag: '핵심 요약',
        headlineTitle: getDisplayTitle(memo),
        governingTakeaway: cleanLines[0] || '',
        keyBullets: cleanLines.slice(1, 5),
        highlightMetrics: [],
        businessActionTip: ''
      });
    }
    return {
      deckTitle: getDisplayTitle(memo),
      deckSubtitle: '',
      slides: slides,
      theme: 'consultingWhite',
      displayMode: 'hybridUpgraded',
      generatedEngineLabel: ''
    };
  }

  function parseTimestampToSeconds(text) {
    if (!text) return undefined;
    const m = String(text).match(/(?:\[|\b)(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\]|\b)/);
    if (!m) return undefined;
    if (m[3] !== undefined) {
      return parseInt(m[1], 10) * 3600 + parseInt(m[2], 10) * 60 + parseInt(m[3], 10);
    }
    return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
  }

  function buildSmartStandaloneSlideDeck(memo, engineLabel) {
    const baseTitle = getDisplayTitle(memo).replace(/^\[(슬라이드|마인드맵)\]\s*/, '').trim() || '핵심 브리핑';
    const raw = (memo.content || '').replace(/\r\n/g, '\n').trim();
    if (!raw) {
      return {
        deckTitle: baseTitle,
        deckSubtitle: '모바일 슬라이드 브리핑',
        slides: [{
          id: newUUID(),
          slideNumber: 1,
          categoryTag: '핵심 요약',
          headlineTitle: baseTitle,
          governingTakeaway: '원본 메모에 내용을 입력한 뒤 슬라이드를 생성해 보세요.',
          keyBullets: ['제목과 핵심 포인트를 작성하면 자동으로 다중 슬라이드로 구조화됩니다.'],
          highlightMetrics: [],
          businessActionTip: ''
        }],
        theme: 'consultingWhite',
        displayMode: 'hybridUpgraded',
        generatedEngineLabel: engineLabel || '모바일 즉시 생성'
      };
    }

    const lines = raw.split('\n');
    const sections = [];
    let current = null;
    const catCycle = ['핵심 개요', '주요 분석', '심층 인사이트', '전략 포인트', '실행 로드맵', '핵심 결론'];

    const pushCurrent = () => {
      if (!current) return;
      if (current.headlineTitle || current.rawItems.length > 0) sections.push(current);
      current = null;
    };

    lines.forEach((rawLine) => {
      const t = rawLine.trim();
      if (!t || /^```/.test(t) || /^---+$/.test(t)) return;
      if (/^#\s+/.test(t) && sections.length === 0 && !current) return;

      const hMatch = t.match(/^(#{2,3})\s+(?:Slide\s*\d+\.?\s*)?(?:\[([^\]]+)\]\s*)?(.+)$/i);
      if (hMatch) {
        pushCurrent();
        const ts = parseTimestampToSeconds(hMatch[3]);
        const cleanHead = hMatch[3].replace(/\s*\[?\d{1,2}:\d{2}(?::\d{2})?\]?\s*/g, ' ').replace(/\*\*/g, '').trim();
        current = {
          categoryTag: hMatch[2] || catCycle[sections.length % catCycle.length],
          headlineTitle: cleanHead || ('핵심 포인트 ' + (sections.length + 1)),
          timestampSeconds: ts,
          rawItems: []
        };
        return;
      }

      const tsLineMatch = !current || current.rawItems.length >= 4 ? t.match(/^\[(\d{1,2}:\d{2}(?::\d{2})?)\]\s+(.+)$/) : null;
      if (tsLineMatch && sections.length < 8) {
        pushCurrent();
        const bodyTxt = tsLineMatch[2].replace(/\*\*/g, '').trim();
        current = {
          categoryTag: '타임라인 핵심',
          headlineTitle: bodyTxt.length > 42 ? (bodyTxt.slice(0, 42).trim() + '…') : bodyTxt,
          timestampSeconds: parseTimestampToSeconds('[' + tsLineMatch[1] + ']'),
          rawItems: [bodyTxt]
        };
        return;
      }

      if (!current) {
        current = {
          categoryTag: catCycle[sections.length % catCycle.length],
          headlineTitle: sections.length === 0 ? (baseTitle + ' — 핵심 요약') : ('주요 포인트 ' + (sections.length + 1)),
          timestampSeconds: parseTimestampToSeconds(t),
          rawItems: []
        };
      }
      current.rawItems.push(t);
      if (current.rawItems.length >= 6 && sections.length < 7) {
        pushCurrent();
      }
    });
    pushCurrent();

    // If single unheaded block with long paragraphs/sentences, split cleanly into 3-6 slides
    if (sections.length === 1 && sections[0].rawItems.length <= 2) {
      const sentences = raw
        .replace(/^#\s+.+$/m, '')
        .split(/(?<=[.!?다요죠음함])\s+|\n+/)
        .map((s) => stripMarkdownForPreview(s).trim())
        .filter((s) => s.length >= 6);
      if (sentences.length >= 4) {
        sections.length = 0;
        const chunkSize = Math.max(3, Math.ceil(sentences.length / Math.min(6, Math.ceil(sentences.length / 3))));
        for (let i = 0; i < sentences.length; i += chunkSize) {
          const group = sentences.slice(i, i + chunkSize);
          const first = group[0];
          sections.push({
            categoryTag: catCycle[sections.length % catCycle.length],
            headlineTitle: first.length > 38 ? (first.slice(0, 38).trim() + '…') : first,
            timestampSeconds: parseTimestampToSeconds(group.join(' ')),
            rawItems: group
          });
        }
      }
    }

    const slides = sections.slice(0, 12).map((sec, idx) => {
      let takeaway = '';
      let actionTip = '';
      const bullets = [];
      const metrics = [];

      sec.rawItems.forEach((item) => {
        const stripped = item.replace(/^[-*•]\s+/, '').replace(/^\d+\.\s+/, '').replace(/^>\s*/, '').trim();
        if (!stripped) return;

        const plain = stripped.replace(/\*\*/g, '').trim();
        if (/^(핵심\s*결론|결론|요약|핵심)\s*[:：]/.test(plain) && !takeaway) {
          takeaway = plain.replace(/^(핵심\s*결론|결론|요약|핵심)\s*[:：]\s*/, '').trim();
          return;
        }
        if (/^(실전\s*적용|실행\s*팁|액션|적용\s*포인트|체크)\s*[:：]/.test(plain) && !actionTip) {
          actionTip = plain.replace(/^(실전\s*적용|실행\s*팁|액션|적용\s*포인트|체크)\s*[:：]\s*/, '').trim();
          return;
        }
        if (/^\[[ xX]\]\s+/.test(plain) && !actionTip) {
          actionTip = plain.replace(/^\[[ xX]\]\s+/, '').trim();
          return;
        }

        const kvMatch = stripped.match(/^\*\*([^*]{1,22})\*\*\s*[:：]\s*(.+)$/) || plain.match(/^([^:：]{2,16})\s*[:：]\s*([^:：]{2,42})$/);
        if (kvMatch && metrics.length < 4 && (/[0-9%$₩만억배초분시간일월년+]/.test(kvMatch[2]) || kvMatch[2].length <= 26)) {
          metrics.push({
            id: newUUID(),
            label: kvMatch[1].replace(/\*\*/g, '').trim(),
            value: kvMatch[2].replace(/\*\*/g, '').trim(),
            detail: ''
          });
          return;
        }

        const cleanBullet = stripMarkdownForPreview(plain);
        if (cleanBullet) bullets.push(cleanBullet);
      });

      if (!takeaway && bullets.length > 0) {
        takeaway = bullets.shift();
      }
      if (!actionTip && bullets.length > 4) {
        actionTip = bullets.pop();
      }

      const slideObj = {
        id: newUUID(),
        slideNumber: idx + 1,
        categoryTag: sec.categoryTag || catCycle[idx % catCycle.length],
        headlineTitle: sec.headlineTitle || ('슬라이드 ' + (idx + 1)),
        governingTakeaway: takeaway || sec.headlineTitle || baseTitle,
        keyBullets: bullets.slice(0, 5),
        highlightMetrics: metrics,
        businessActionTip: actionTip
      };
      if (typeof sec.timestampSeconds === 'number') {
        slideObj.timestampSeconds = sec.timestampSeconds;
      }
      return slideObj;
    });

    return {
      deckTitle: baseTitle,
      deckSubtitle: '총 ' + slides.length + '장 핵심 브리핑',
      slides: slides,
      theme: 'consultingWhite',
      displayMode: 'hybridUpgraded',
      generatedEngineLabel: engineLabel || '모바일 즉시 생성 · Smart Consulting'
    };
  }

  function buildRemoteStatusBanner(engineLabel) {
    const lbl = String(engineLabel || '');
    if (!lbl.startsWith('REMOTE_')) return null;
    const banner = document.createElement('div');
    const isError = lbl.startsWith('REMOTE_ERROR:');
    const isRunning = lbl.startsWith('REMOTE_RUNNING:');
    banner.className = 'remote-build-banner' + (isError ? ' error' : '');

    const textSpan = document.createElement('div');
    if (isError) {
      textSpan.textContent = '⚠️ Mac AI 제작 오류: ' + lbl.replace(/^REMOTE_ERROR:\s*/, '') + ' (아래 프리뷰 슬라이드는 바로 열람 가능합니다)';
    } else if (isRunning) {
      textSpan.textContent = '⚙️ Mac GDMemo에서 원본 도표 캡처 및 AI 고밀도 합성을 진행하고 있습니다. 완료되면 이 화면이 자동 업데이트됩니다.';
    } else {
      textSpan.textContent = '🖥️ Mac GDMemo로 AI 제작 명령을 전송했습니다. Mac 앱이 실행 중이면 자동으로 합성 후 동기화됩니다. (대기 중에도 아래 스마트 프리뷰를 바로 볼 수 있습니다)';
    }
    banner.appendChild(textSpan);

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.className = 'secondary-btn small-btn';
    refreshBtn.style.flexShrink = '0';
    refreshBtn.textContent = '🔄 상태 확인';
    refreshBtn.addEventListener('click', () => {
      if (isSyncConfigured()) syncWithSupabase(true);
      else showToast('먼저 클라우드 동기화를 연결해 주세요.');
    });
    banner.appendChild(refreshBtn);
    return banner;
  }

  function resolveSourceMemoForVisualBuild(memo) {
    if (!memo) return null;
    if ((memo.kind === 'slideDeck' || memo.kind === 'mindMap') && memo.linkedMemoId) {
      const linked = state.memos.find((m) => m.id === memo.linkedMemoId && !m.isTrashed);
      if (linked && (linked.content || '').trim()) return linked;
    }
    return memo;
  }

  function triggerSlideDeckCreation(memo, useMacAI) {
    const src = resolveSourceMemoForVisualBuild(memo);
    if (!src) return;
    if (useMacAI && !isSyncConfigured()) {
      showToast('⚠️ Mac AI 원격 명령을 쓰려면 먼저 상단 ☁️ 클라우드 동기화를 연결해 주세요.');
      return;
    }
    const baseTitle = getDisplayTitle(src).replace(/^\[(슬라이드|마인드맵)\]\s*/, '').trim() || '새 메모';
    const engine = useMacAI ? 'REMOTE_CMD:BUILD_SLIDES' : '모바일 즉시 생성 · Smart Consulting';
    const deck = buildSmartStandaloneSlideDeck(src, engine);
    const now = new Date().toISOString();
    const created = {
      id: newUUID(),
      title: '[슬라이드] ' + baseTitle,
      content: slideDeckToMarkdownOutline(deck),
      folderId: src.folderId || null,
      theme: 'blue',
      isStarred: false,
      isTrashed: false,
      fontSize: 14.0,
      kind: 'slideDeck',
      linkedMemoId: src.id,
      mindMapData: null,
      slideDeckData: deck,
      createdAt: now,
      updatedAt: now
    };
    state.memos.unshift(created);
    state.selectedMemoId = created.id;
    state.slideIndexByMemo[created.id] = 0;
    delete state.activeTextTabByMemo[created.id];
    state.activeRawMemoId = null;
    if (window.innerWidth < 820) state.mobileView = 'detail';
    schedulePersistAndSync([], [created.id]);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast(useMacAI
      ? '🖥️ Mac GDMemo에 AI 슬라이드 제작 명령을 보냈습니다!'
      : ('📊 슬라이드 ' + deck.slides.length + '장이 즉시 생성되었습니다!'));
  }

  function triggerMindMapCreation(memo, useMacAI) {
    const src = resolveSourceMemoForVisualBuild(memo);
    if (!src) return;
    if (useMacAI && !isSyncConfigured()) {
      showToast('⚠️ Mac AI 원격 명령을 쓰려면 먼저 상단 ☁️ 클라우드 동기화를 연결해 주세요.');
      return;
    }
    const baseTitle = getDisplayTitle(src).replace(/^\[(슬라이드|마인드맵)\]\s*/, '').trim() || '새 메모';
    const mmDoc = buildMindMapFromMarkdown(baseTitle, src.content || '');
    mmDoc.generatedEngineLabel = useMacAI ? 'REMOTE_CMD:BUILD_MINDMAP' : '모바일 즉시 생성 · Interactive Tree';
    const now = new Date().toISOString();
    const created = {
      id: newUUID(),
      title: '[마인드맵] ' + baseTitle,
      content: mindMapNodeToOutline(mmDoc.root, 0),
      folderId: src.folderId || null,
      theme: 'purple',
      isStarred: false,
      isTrashed: false,
      fontSize: 14.0,
      kind: 'mindMap',
      linkedMemoId: src.id,
      mindMapData: mmDoc,
      slideDeckData: null,
      createdAt: now,
      updatedAt: now
    };
    state.memos.unshift(created);
    state.selectedMemoId = created.id;
    delete state.activeTextTabByMemo[created.id];
    state.activeRawMemoId = null;
    if (window.innerWidth < 820) state.mobileView = 'detail';
    schedulePersistAndSync([], [created.id]);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(false);
    showToast(useMacAI
      ? '🖥️ Mac GDMemo에 AI 마인드맵 제작 명령을 보냈습니다!'
      : '🧠 인터랙티브 마인드맵 메모가 즉시 생성되었습니다!');
  }

  function openCreateVisualMemoSheet(memo) {
    if (!memo || memo.isTrashed) return;
    const src = resolveSourceMemoForVisualBuild(memo);
    const srcTitle = getDisplayTitle(src);
    openSheet('📊 슬라이드 · 마인드맵 만들기', (body) => {
      const desc = document.createElement('p');
      desc.className = 'hint-box';
      desc.style.marginBottom = '10px';
      desc.textContent = '원본 메모 "' + srcTitle + '" 기반으로 슬라이드 덱이나 마인드맵을 생성합니다. Mac이 켜져 있으면 원격 AI·도표 캡처 명령을 보낼 수 있고, Mac이 꺼져 있어도 모바일에서 1초 만에 바로 만들 수 있습니다.';
      body.appendChild(desc);

      addSheetButton(body, '⚡ 모바일에서 즉시 슬라이드 덱 만들기', '1초 완성 · 오프라인 가능', false, () => {
        triggerSlideDeckCreation(memo, false);
      });
      addSheetButton(body, '🖥️ Mac AI로 고밀도 슬라이드 제작 명령', '도표 캡처 + Mac AI 합성', false, () => {
        triggerSlideDeckCreation(memo, true);
      });
      addSheetButton(body, '⚡ 모바일에서 즉시 마인드맵 메모 만들기', '1초 완성 · 트리 자동 구조화', false, () => {
        triggerMindMapCreation(memo, false);
      });
      addSheetButton(body, '🖥️ Mac AI로 마인드맵 제작 명령', 'Mac AI 심층 구조화', false, () => {
        triggerMindMapCreation(memo, true);
      });
    });
  }

  function ensureSlideDeckDocument(memo) {
    if (memo.slideDeckData && Array.isArray(memo.slideDeckData.slides) && memo.slideDeckData.slides.length > 0) {
      return memo.slideDeckData;
    }
    return buildFallbackSlideDeck(memo);
  }

  function slideDeckToMarkdownOutline(doc) {
    const out = ['# ' + (doc.deckTitle || '슬라이드 덱')];
    if (doc.deckSubtitle) out.push(doc.deckSubtitle);
    (doc.slides || []).forEach((sl, idx) => {
      const num = sl.slideNumber || (idx + 1);
      const ts = formatSlideSeconds(sl.timestampSeconds);
      out.push('\n## Slide ' + num + '. [' + (sl.categoryTag || '핵심 전략') + '] ' + (sl.headlineTitle || '') + (ts ? ' ' + ts : ''));
      if (sl.governingTakeaway) out.push('- **핵심 결론**: ' + sl.governingTakeaway);
      (sl.highlightMetrics || []).forEach((m) => {
        const det = m.detail ? ' (' + m.detail + ')' : '';
        out.push('- **' + (m.label || '') + '**: ' + (m.value || '') + det);
      });
      (sl.keyBullets || []).forEach((b) => out.push('- ' + b));
      if (sl.businessActionTip) out.push('- **실전 적용**: ' + sl.businessActionTip);
    });
    return out.join('\n');
  }

  function openCaptureZoomModal(src, caption) {
    if (!src) return;
    const backdrop = document.getElementById('capture-zoom-backdrop');
    const img = document.getElementById('capture-zoom-img');
    const cap = document.getElementById('capture-zoom-caption');
    img.src = src;
    cap.textContent = caption || '원본 도표 캡처';
    backdrop.classList.remove('hidden');
  }

  function closeCaptureZoomModal() {
    const backdrop = document.getElementById('capture-zoom-backdrop');
    if (backdrop) backdrop.classList.add('hidden');
  }

  function openSlideQuickEditSheet(memo, doc, slideIdx) {
    const slide = doc.slides[slideIdx];
    if (!slide || memo.isTrashed) return;
    openSheet('✏️ 슬라이드 #' + (slide.slideNumber || (slideIdx + 1)) + ' 편집', (body) => {
      const mkLabel = (t) => {
        const l = document.createElement('label');
        l.className = 'field-label';
        l.textContent = t;
        return l;
      };
      const titleIn = document.createElement('input');
      titleIn.className = 'text-input';
      titleIn.value = slide.headlineTitle || '';

      const takeIn = document.createElement('input');
      takeIn.className = 'text-input';
      takeIn.value = slide.governingTakeaway || '';

      const bulletsTa = document.createElement('textarea');
      bulletsTa.className = 'text-input';
      bulletsTa.rows = 4;
      bulletsTa.value = (slide.keyBullets || []).join('\n');

      const actionIn = document.createElement('input');
      actionIn.className = 'text-input';
      actionIn.value = slide.businessActionTip || '';

      const saveBtn = document.createElement('button');
      saveBtn.type = 'button';
      saveBtn.className = 'primary-btn';
      saveBtn.style.marginTop = '8px';
      saveBtn.textContent = '변경 저장 및 동기화';
      saveBtn.addEventListener('click', () => {
        if (!memo.slideDeckData) memo.slideDeckData = doc;
        const target = memo.slideDeckData.slides[slideIdx];
        if (target) {
          target.headlineTitle = titleIn.value.trim() || target.headlineTitle;
          target.governingTakeaway = takeIn.value.trim();
          target.keyBullets = bulletsTa.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
          target.businessActionTip = actionIn.value.trim();
          memo.content = slideDeckToMarkdownOutline(memo.slideDeckData);
          memo.updatedAt = new Date().toISOString();
          schedulePersistAndSync([], [memo.id]);
        }
        closeSheet();
        renderAll(true);
        showToast('✓ 슬라이드가 저장·동기화되었습니다.');
      });

      body.appendChild(mkLabel('슬라이드 제목'));
      body.appendChild(titleIn);
      body.appendChild(mkLabel('1줄 핵심 결론'));
      body.appendChild(takeIn);
      body.appendChild(mkLabel('핵심 요점 (줄바꿈으로 구분)'));
      body.appendChild(bulletsTa);
      body.appendChild(mkLabel('하단 실전 적용 지침'));
      body.appendChild(actionIn);
      body.appendChild(saveBtn);
    });
  }

  function renderSlideDeckInto(container, memo) {
    container.innerHTML = '';
    container.classList.toggle('fullscreen', Boolean(state.slideFullscreen));

    const doc = ensureSlideDeckDocument(memo);
    const slides = doc.slides || [];
    if (!slides.length) return;

    let curIdx = typeof state.slideIndexByMemo[memo.id] === 'number' ? state.slideIndexByMemo[memo.id] : 0;
    curIdx = Math.max(0, Math.min(slides.length - 1, curIdx));
    state.slideIndexByMemo[memo.id] = curIdx;
    const slide = slides[curIdx];

    const curMode = doc.displayMode || 'hybridUpgraded';
    const curTheme = doc.theme || 'consultingWhite';
    const captureSrc = slide.capturedImageDataURL || '';

    // 1. Top Control Strip (Display Mode + 3 Themes + Quick Edit + Fullscreen)
    const toolbar = document.createElement('div');
    toolbar.className = 'studio-toolbar';

    const modeGroup = document.createElement('div');
    modeGroup.className = 'studio-pill-group';
    [
      { id: 'hybridUpgraded', label: '하이브리드' },
      { id: 'cleanVector', label: '클린 벡터' },
      { id: 'originalCapture', label: '원본 캡처' }
    ].forEach((mItem) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'studio-pill-btn' + (curMode === mItem.id ? ' active' : '');
      b.textContent = mItem.label;
      b.addEventListener('click', () => {
        if (!memo.slideDeckData) memo.slideDeckData = doc;
        memo.slideDeckData.displayMode = mItem.id;
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        renderSlideDeckInto(container, memo);
      });
      modeGroup.appendChild(b);
    });
    toolbar.appendChild(modeGroup);

    const themeGroup = document.createElement('div');
    themeGroup.className = 'studio-pill-group';
    [
      { id: 'consultingWhite', label: '화이트' },
      { id: 'executiveNavy', label: '네이비' },
      { id: 'modernSlate', label: '다크' }
    ].forEach((tItem) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'studio-pill-btn' + (curTheme === tItem.id ? ' active' : '');
      b.textContent = tItem.label;
      b.addEventListener('click', () => {
        if (!memo.slideDeckData) memo.slideDeckData = doc;
        memo.slideDeckData.theme = tItem.id;
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        renderSlideDeckInto(container, memo);
      });
      themeGroup.appendChild(b);
    });
    toolbar.appendChild(themeGroup);

    if (!memo.isTrashed) {
      const editChip = document.createElement('button');
      editChip.type = 'button';
      editChip.className = 'studio-action-chip';
      editChip.textContent = '✏️ 편집';
      editChip.addEventListener('click', () => openSlideQuickEditSheet(memo, doc, curIdx));
      toolbar.appendChild(editChip);
    }

    const fsBtn = document.createElement('button');
    fsBtn.type = 'button';
    fsBtn.className = 'studio-action-chip' + (state.slideFullscreen ? ' active' : '');
    fsBtn.textContent = state.slideFullscreen ? '✕ 전체화면 닫기' : '⛶ 전체화면';
    fsBtn.addEventListener('click', () => {
      state.slideFullscreen = !state.slideFullscreen;
      renderSlideDeckInto(container, memo);
    });
    toolbar.appendChild(fsBtn);
    container.appendChild(toolbar);

    // 2. Horizontal Filmstrip Thumbnail Rail
    const filmstrip = document.createElement('div');
    filmstrip.className = 'slide-filmstrip';
    slides.forEach((sl, idx) => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'slide-thumb-chip' + (idx === curIdx ? ' active' : '');
      if (sl.capturedImageDataURL) {
        const mini = document.createElement('img');
        mini.className = 'slide-thumb-mini-img';
        mini.src = sl.capturedImageDataURL;
        mini.alt = '';
        chip.appendChild(mini);
      }
      const meta = document.createElement('div');
      meta.className = 'slide-thumb-meta';
      const ts = formatSlideSeconds(sl.timestampSeconds);
      meta.innerHTML =
        '<div class="slide-thumb-top"><span>#' + (sl.slideNumber || (idx + 1)) + ' ' + escapeHtml(sl.categoryTag || '핵심') + '</span>' +
        (ts ? '<span>' + escapeHtml(ts) + '</span>' : '') + '</div>' +
        '<div class="slide-thumb-title">' + escapeHtml(sl.headlineTitle || ('슬라이드 ' + (idx + 1))) + '</div>';
      chip.appendChild(meta);
      chip.addEventListener('click', () => {
        state.slideIndexByMemo[memo.id] = idx;
        renderSlideDeckInto(container, memo);
      });
      filmstrip.appendChild(chip);
    });
    container.appendChild(filmstrip);

    requestAnimationFrame(() => {
      const activeChip = filmstrip.querySelector('.slide-thumb-chip.active');
      if (activeChip && activeChip.scrollIntoView) {
        activeChip.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' });
      }
    });

    // 3. Main Slide Stage (Touch Swipe Left/Right Enabled)
    const stage = document.createElement('div');
    stage.className = 'slide-stage';

    const remoteBanner = buildRemoteStatusBanner(doc.generatedEngineLabel);
    if (remoteBanner) stage.appendChild(remoteBanner);

    const card = document.createElement('div');
    card.className = 'slide-canvas-card theme-' + curTheme;

    // Header Row
    const headerRow = document.createElement('div');
    headerRow.className = 'sl-header-row';
    const tsStr = formatSlideSeconds(slide.timestampSeconds);
    headerRow.innerHTML =
      '<div class="sl-header-left">' +
        '<span class="sl-cat-pill">' + escapeHtml(slide.categoryTag || '핵심 전략') + '</span>' +
        (tsStr ? '<span class="sl-ts-label">⏱ 원본 시점 ' + escapeHtml(tsStr) + '</span>' : '') +
      '</div>' +
      '<span class="sl-num-badge">' + (slide.slideNumber || (curIdx + 1)) + ' / ' + slides.length + '</span>';
    card.appendChild(headerRow);

    // Headline
    const h2 = document.createElement('h2');
    h2.className = 'sl-headline';
    h2.textContent = slide.headlineTitle || ('슬라이드 ' + (curIdx + 1));
    card.appendChild(h2);

    // Governing Takeaway
    if (slide.governingTakeaway && !(curMode === 'originalCapture' && captureSrc)) {
      const take = document.createElement('div');
      take.className = 'sl-takeaway';
      take.innerHTML = '<div class="sl-takeaway-bar"></div><div>' + escapeHtml(slide.governingTakeaway) + '</div>';
      card.appendChild(take);
    }

    // Body Layout by Mode
    const buildCaptureBox = (isFull) => {
      const col = document.createElement('div');
      col.className = 'sl-capture-col';
      const frame = document.createElement('div');
      frame.className = 'sl-capture-frame' + (isFull ? ' full-capture' : '');
      const img = document.createElement('img');
      img.src = captureSrc;
      img.alt = slide.headlineTitle || '도표 캡처';
      const tag = document.createElement('span');
      tag.className = 'sl-capture-tag';
      tag.textContent = '원본 캡처 ' + (tsStr || '') + ' · 탭하여 확대';
      frame.appendChild(img);
      frame.appendChild(tag);
      frame.addEventListener('click', () => {
        openCaptureZoomModal(captureSrc, '#' + (slide.slideNumber || (curIdx + 1)) + ' ' + (slide.headlineTitle || '원본 도표 캡처'));
      });
      col.appendChild(frame);
      if (slide.ocrSummary) {
        const ocr = document.createElement('div');
        ocr.className = 'sl-ocr-note';
        ocr.textContent = '🔍 도표 인식 키워드: ' + slide.ocrSummary;
        col.appendChild(ocr);
      }
      return col;
    };

    const buildInsightsCol = (isCleanVector) => {
      const col = document.createElement('div');
      col.className = 'sl-insights-col';
      const metrics = Array.isArray(slide.highlightMetrics) ? slide.highlightMetrics.slice(0, 3) : [];
      if (metrics.length > 0) {
        const mGrid = document.createElement('div');
        mGrid.className = 'sl-metrics-grid';
        metrics.forEach((m, mIdx) => {
          const mc = document.createElement('div');
          mc.className = 'sl-metric-card';
          mc.innerHTML =
            '<div class="sl-metric-top"><span>' + escapeHtml(m.label || '핵심 지표') + '</span><span>0' + (mIdx + 1) + '</span></div>' +
            '<div class="sl-metric-val">' + escapeHtml(m.value || '') + '</div>' +
            (m.detail ? '<div class="sl-metric-det">' + escapeHtml(m.detail) + '</div>' : '');
          mGrid.appendChild(mc);
        });
        col.appendChild(mGrid);
      }

      const bullets = Array.isArray(slide.keyBullets) ? slide.keyBullets : [];
      if (bullets.length > 0) {
        const bCard = document.createElement('div');
        bCard.className = 'sl-bullets-card';
        bullets.forEach((bTxt, bIdx) => {
          const row = document.createElement('div');
          row.className = 'sl-bullet-row';
          if (isCleanVector) {
            row.innerHTML = '<span class="sl-point-tag">POINT ' + (bIdx + 1) + '</span><div>' + escapeHtml(bTxt) + '</div>';
          } else {
            row.innerHTML = '<span class="sl-bullet-num">' + (bIdx + 1) + '</span><div>' + escapeHtml(bTxt) + '</div>';
          }
          bCard.appendChild(row);
        });
        col.appendChild(bCard);
      }
      return col;
    };

    const bodyGrid = document.createElement('div');
    if (curMode === 'originalCapture' && captureSrc) {
      bodyGrid.className = 'sl-body-grid';
      bodyGrid.appendChild(buildCaptureBox(true));
    } else if (curMode === 'hybridUpgraded' && captureSrc) {
      bodyGrid.className = 'sl-body-grid hybrid-split';
      // On portrait mobile, put chart capture right above insights for instant visual recognition; on >=700px CSS grid displays side-by-side
      if (window.innerWidth < 700) {
        bodyGrid.appendChild(buildCaptureBox(false));
        bodyGrid.appendChild(buildInsightsCol(false));
      } else {
        bodyGrid.appendChild(buildInsightsCol(false));
        bodyGrid.appendChild(buildCaptureBox(false));
      }
    } else {
      bodyGrid.className = 'sl-body-grid';
      bodyGrid.appendChild(buildInsightsCol(true));
      if (curMode === 'originalCapture' && !captureSrc) {
        const hint = document.createElement('div');
        hint.className = 'sl-ocr-note';
        hint.textContent = '💡 이 슬라이드에는 저장된 도표 캡처 이미지가 없어 클린 벡터 모드로 표시 중입니다. (Mac GDMemo 실행 시 로컬 캡처가 자동 업로드됩니다)';
        bodyGrid.appendChild(hint);
      }
    }
    card.appendChild(bodyGrid);

    if (slide.businessActionTip && !(curMode === 'originalCapture' && captureSrc)) {
      const banner = document.createElement('div');
      banner.className = 'sl-action-banner';
      banner.innerHTML = '<span>⚡</span><div>' + escapeHtml(slide.businessActionTip) + '</div>';
      card.appendChild(banner);
    }

    stage.appendChild(card);

    // Touch Swipe Left / Right Gesture
    let touchStartX = 0;
    let touchStartY = 0;
    stage.addEventListener('touchstart', (e) => {
      if (!e.touches || e.touches.length !== 1) return;
      touchStartX = e.touches[0].clientX;
      touchStartY = e.touches[0].clientY;
    }, { passive: true });

    stage.addEventListener('touchend', (e) => {
      if (!e.changedTouches || e.changedTouches.length !== 1) return;
      const dx = e.changedTouches[0].clientX - touchStartX;
      const dy = e.changedTouches[0].clientY - touchStartY;
      if (Math.abs(dx) > 46 && Math.abs(dx) > Math.abs(dy) * 1.35) {
        if (dx < 0 && curIdx < slides.length - 1) {
          state.slideIndexByMemo[memo.id] = curIdx + 1;
          renderSlideDeckInto(container, memo);
        } else if (dx > 0 && curIdx > 0) {
          state.slideIndexByMemo[memo.id] = curIdx - 1;
          renderSlideDeckInto(container, memo);
        }
      }
    }, { passive: true });

    container.appendChild(stage);

    // 4. Bottom Slide Stepper Bar
    const stepper = document.createElement('div');
    stepper.className = 'slide-stepper-bar';

    const prevBtn = document.createElement('button');
    prevBtn.type = 'button';
    prevBtn.className = 'slide-nav-btn';
    prevBtn.textContent = '← 이전';
    prevBtn.disabled = curIdx <= 0;
    prevBtn.addEventListener('click', () => {
      if (curIdx > 0) {
        state.slideIndexByMemo[memo.id] = curIdx - 1;
        renderSlideDeckInto(container, memo);
      }
    });

    const counter = document.createElement('span');
    counter.className = 'slide-counter-label';
    counter.textContent = '슬라이드 ' + (curIdx + 1) + ' / ' + slides.length + (captureSrc ? ' · 도표 포함' : '');

    const nextBtn = document.createElement('button');
    nextBtn.type = 'button';
    nextBtn.className = 'slide-nav-btn';
    nextBtn.textContent = '다음 →';
    nextBtn.disabled = curIdx >= slides.length - 1;
    nextBtn.addEventListener('click', () => {
      if (curIdx < slides.length - 1) {
        state.slideIndexByMemo[memo.id] = curIdx + 1;
        renderSlideDeckInto(container, memo);
      }
    });

    stepper.appendChild(prevBtn);
    stepper.appendChild(counter);
    stepper.appendChild(nextBtn);
    container.appendChild(stepper);
  }

  // --- Mind Map Studio Engine (Deterministic 2D SVG Bezier Layout + Mobile Collapsible Tree) ---
  const MM_BRANCH_COLORS = [
    '#2973e6', // Royal Blue
    '#1c9e73', // Emerald
    '#7a54d6', // Indigo Violet
    '#d9751a', // Warm Amber
    '#d6456b', // Rose Coral
    '#1791ad'  // Deep Teal
  ];

  function getBranchColor(branchIdx) {
    if (typeof branchIdx !== 'number' || branchIdx < 0) return '#243b6b';
    return MM_BRANCH_COLORS[branchIdx % MM_BRANCH_COLORS.length];
  }

  function buildMindMapFromMarkdown(title, markdown) {
    const root = {
      id: newUUID(),
      title: title || '마인드맵',
      subtitle: null,
      badge: null,
      timestamp: null,
      isCollapsed: false,
      children: []
    };
    const lines = (markdown || '').replace(/\r\n/g, '\n').split('\n');
    let curH2 = null;
    let curH3 = null;
    lines.forEach((rawLine) => {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('```') || /^[-*_]{3,}$/.test(trimmed)) return;
      const h1 = trimmed.match(/^#\s+(.+)$/);
      if (h1) {
        if (!title) root.title = h1[1].trim();
        return;
      }
      const h2 = trimmed.match(/^##\s+(.+)$/);
      if (h2) {
        curH2 = { id: newUUID(), title: h2[1].replace(/\*\*/g, '').trim(), subtitle: null, badge: null, timestamp: null, isCollapsed: false, children: [] };
        root.children.push(curH2);
        curH3 = null;
        return;
      }
      const h3 = trimmed.match(/^###\s+(.+)$/);
      if (h3) {
        curH3 = { id: newUUID(), title: h3[1].replace(/\*\*/g, '').trim(), subtitle: null, badge: null, timestamp: null, isCollapsed: false, children: [] };
        if (curH2) curH2.children.push(curH3);
        else root.children.push(curH3);
        return;
      }
      const b = rawLine.match(/^(\s*)([-*+•]|\d+\.)\s+(.+)$/);
      if (b) {
        let txt = b[3].replace(/^\[[ xX]\]\s+/, '').replace(/\*\*/g, '').trim();
        let sub = null;
        const sepIdx = txt.indexOf(' — ');
        const colonIdx = txt.indexOf(': ');
        if (sepIdx > 0) {
          sub = txt.slice(sepIdx + 3).trim();
          txt = txt.slice(0, sepIdx).trim();
        } else if (colonIdx > 0 && colonIdx < 28) {
          sub = txt.slice(colonIdx + 2).trim();
          txt = txt.slice(0, colonIdx).trim();
        }
        const node = { id: newUUID(), title: txt, subtitle: sub, badge: null, timestamp: null, isCollapsed: false, children: [] };
        const indent = b[1].replace(/\t/g, '  ').length;
        const parentBranch = curH3 || curH2;
        if (indent >= 2 && parentBranch && parentBranch.children.length > 0) {
          parentBranch.children[parentBranch.children.length - 1].children.push(node);
        } else if (parentBranch) {
          parentBranch.children.push(node);
        } else {
          root.children.push(node);
        }
      }
    });
    return {
      root: root,
      layoutStyle: 'radialBalanced',
      generatedEngineLabel: ''
    };
  }

  function ensureMindMapDocument(memo) {
    if (memo.mindMapData && memo.mindMapData.root) {
      return memo.mindMapData;
    }
    if (!memo._cachedAdhocMindMap || memo._cachedAdhocSrc !== memo.content) {
      memo._cachedAdhocMindMap = buildMindMapFromMarkdown(getDisplayTitle(memo), memo.content);
      memo._cachedAdhocSrc = memo.content;
    }
    return memo._cachedAdhocMindMap;
  }

  function mindMapNodeToOutline(node, depth) {
    const d = depth || 0;
    const lines = [];
    const tsPart = node.timestamp ? (' ' + node.timestamp) : '';
    const badgePart = node.badge ? ('[' + node.badge + '] ') : '';
    const subPart = node.subtitle ? (' — ' + node.subtitle) : '';
    if (d === 0) lines.push('# ' + node.title + subPart);
    else if (d === 1) lines.push('\n## ' + badgePart + node.title + tsPart + subPart);
    else lines.push('  '.repeat(Math.max(0, d - 2)) + '- **' + badgePart + node.title + '**' + tsPart + subPart);
    (node.children || []).forEach((ch) => lines.push(mindMapNodeToOutline(ch, d + 1)));
    return lines.join('\n');
  }

  function estimateMMCardSize(node, depth) {
    const tLen = (node.title || '').length;
    const sLen = (node.subtitle || '').length;
    if (depth === 0) {
      const w = Math.min(290, Math.max(200, tLen * 13 + 52));
      return { width: w, height: sLen ? 80 : 58 };
    }
    if (depth === 1) {
      const w = Math.min(260, Math.max(176, Math.max(tLen * 11.5 + 46, sLen * 8.5 + 34)));
      let h = 46;
      if (node.badge || node.timestamp) h += 17;
      if (sLen) h += (sLen > 24 ? 30 : 18);
      return { width: w, height: h };
    }
    const w = Math.min(248, Math.max(162, Math.max(tLen * 10.5 + 36, sLen * 8 + 32)));
    let h = 40;
    if (node.badge || node.timestamp) h += 15;
    if (sLen) h += (sLen > 26 ? 28 : 16);
    return { width: w, height: h };
  }

  function computeMMSubtreeHeight(node, depth) {
    const own = estimateMMCardSize(node, depth);
    const kids = Array.isArray(node.children) ? node.children : [];
    if (node.isCollapsed || !kids.length) return own.height;
    const gap = depth === 0 ? 26 : 15;
    let sum = 0;
    kids.forEach((ch, idx) => {
      if (idx > 0) sum += gap;
      sum += computeMMSubtreeHeight(ch, depth + 1);
    });
    return Math.max(own.height, sum);
  }

  function computeMindMapLayout(root, style) {
    const placed = [];
    const rootSize = estimateMMCardSize(root, 0);
    const rootRect = { x: -rootSize.width / 2, y: -rootSize.height / 2, width: rootSize.width, height: rootSize.height };
    placed.push({
      id: root.id,
      node: root,
      rect: rootRect,
      depth: 0,
      branchIndex: -1,
      isLeft: false,
      parentPt: null,
      entryPt: { x: 0, y: 0 }
    });

    const placeSubtree = (node, depth, branchIdx, isLeft, anchorX, centerY, parentExit) => {
      const sz = estimateMMCardSize(node, depth);
      const rx = isLeft ? (anchorX - sz.width) : anchorX;
      const ry = centerY - sz.height / 2;
      const rect = { x: rx, y: ry, width: sz.width, height: sz.height };
      const entryPt = { x: isLeft ? (rx + sz.width) : rx, y: centerY };
      const exitPt = { x: isLeft ? rx : (rx + sz.width), y: centerY };
      placed.push({
        id: node.id,
        node: node,
        rect: rect,
        depth: depth,
        branchIndex: branchIdx,
        isLeft: isLeft,
        parentPt: parentExit,
        entryPt: entryPt
      });
      const kids = Array.isArray(node.children) ? node.children : [];
      if (node.isCollapsed || !kids.length) return;
      const cHeights = kids.map((k) => computeMMSubtreeHeight(k, depth + 1));
      const totalH = cHeights.reduce((a, b) => a + b, 0) + Math.max(0, kids.length - 1) * 15;
      let curY = centerY - totalH / 2;
      const nextAnchorX = isLeft ? (rx - 54) : (rx + sz.width + 54);
      kids.forEach((k, idx) => {
        const ch = cHeights[idx];
        placeSubtree(k, depth + 1, branchIdx, isLeft, nextAnchorX, curY + ch / 2, exitPt);
        curY += ch + 15;
      });
    };

    const layoutSide = (branches, isLeft) => {
      if (!branches.length) return;
      const heights = branches.map((pair) => computeMMSubtreeHeight(pair.node, 1));
      const totalH = heights.reduce((a, b) => a + b, 0) + Math.max(0, branches.length - 1) * 26;
      let curY = -totalH / 2;
      const pAnchor = { x: isLeft ? rootRect.x : (rootRect.x + rootRect.width), y: 0 };
      const anchorX = isLeft ? (rootRect.x - 72) : (rootRect.x + rootRect.width + 72);
      branches.forEach((pair, idx) => {
        const h = heights[idx];
        placeSubtree(pair.node, 1, pair.idx, isLeft, anchorX, curY + h / 2, pAnchor);
        curY += h + 26;
      });
    };

    const topKids = Array.isArray(root.children) ? root.children : [];
    if (!root.isCollapsed && topKids.length > 0) {
      if (style === 'rightTree' || topKids.length === 1) {
        layoutSide(topKids.map((n, idx) => ({ idx, node: n })), false);
      } else {
        const rightB = [];
        const leftB = [];
        let rH = 0;
        let lH = 0;
        topKids.forEach((n, idx) => {
          const h = computeMMSubtreeHeight(n, 1);
          if (rH <= lH) { rightB.push({ idx, node: n }); rH += h + 26; }
          else { leftB.push({ idx, node: n }); lH += h + 26; }
        });
        layoutSide(rightB, false);
        layoutSide(leftB, true);
      }
    }

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    placed.forEach((p) => {
      minX = Math.min(minX, p.rect.x);
      minY = Math.min(minY, p.rect.y);
      maxX = Math.max(maxX, p.rect.x + p.rect.width);
      maxY = Math.max(maxY, p.rect.y + p.rect.height);
    });
    const pad = 56;
    const shiftX = -minX + pad;
    const shiftY = -minY + pad;
    placed.forEach((p) => {
      p.rect = { x: p.rect.x + shiftX, y: p.rect.y + shiftY, width: p.rect.width, height: p.rect.height };
      p.entryPt = { x: p.entryPt.x + shiftX, y: p.entryPt.y + shiftY };
      if (p.parentPt) p.parentPt = { x: p.parentPt.x + shiftX, y: p.parentPt.y + shiftY };
    });
    return {
      nodes: placed,
      width: Math.max(640, (maxX - minX) + pad * 2),
      height: Math.max(420, (maxY - minY) + pad * 2),
      rootCenter: { x: shiftX, y: shiftY }
    };
  }

  function mutateMMTree(node, targetId, fn) {
    if (String(node.id) === String(targetId)) {
      fn(node);
      return true;
    }
    const kids = node.children || [];
    for (let i = 0; i < kids.length; i++) {
      if (mutateMMTree(kids[i], targetId, fn)) return true;
    }
    return false;
  }

  function setAllMMCollapsed(node, collapsed, fromDepth, curDepth) {
    const d = curDepth || 0;
    const kids = node.children || [];
    if (d >= fromDepth && kids.length > 0) {
      node.isCollapsed = collapsed;
    }
    kids.forEach((ch) => setAllMMCollapsed(ch, collapsed, fromDepth, d + 1));
  }

  function findMMNode(node, targetId) {
    if (!node || !targetId) return null;
    if (String(node.id) === String(targetId)) return node;
    const kids = node.children || [];
    for (let i = 0; i < kids.length; i++) {
      const hit = findMMNode(kids[i], targetId);
      if (hit) return hit;
    }
    return null;
  }

  function openMindMapNodeEditSheet(memo, doc, targetNode) {
    if (!targetNode || memo.isTrashed) return;
    openSheet('✏️ 마인드맵 노드 편집', (body) => {
      const mkL = (t) => { const l = document.createElement('label'); l.className = 'field-label'; l.textContent = t; return l; };
      const tIn = document.createElement('input');
      tIn.className = 'text-input';
      tIn.value = targetNode.title || '';

      const sIn = document.createElement('input');
      sIn.className = 'text-input';
      sIn.value = targetNode.subtitle || '';

      const bIn = document.createElement('input');
      bIn.className = 'text-input';
      bIn.value = targetNode.badge || '';

      const saveBtn = document.createElement('button');
      saveBtn.type = 'button';
      saveBtn.className = 'primary-btn';
      saveBtn.style.marginTop = '8px';
      saveBtn.textContent = '노드 저장 및 동기화';
      saveBtn.addEventListener('click', () => {
        if (!memo.mindMapData) {
          memo.mindMapData = doc;
          memo.kind = 'mindMap';
        }
        mutateMMTree(memo.mindMapData.root, targetNode.id, (n) => {
          if (tIn.value.trim()) n.title = tIn.value.trim();
          n.subtitle = sIn.value.trim() || null;
          n.badge = bIn.value.trim() || null;
        });
        memo.content = mindMapNodeToOutline(memo.mindMapData.root, 0);
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        closeSheet();
        renderAll(true);
        showToast('✓ 마인드맵 노드가 저장·동기화되었습니다.');
      });

      const addChildBtn = document.createElement('button');
      addChildBtn.type = 'button';
      addChildBtn.className = 'secondary-btn';
      addChildBtn.textContent = '＋ 이 노드에 하위 항목 추가';
      addChildBtn.addEventListener('click', () => {
        if (!memo.mindMapData) {
          memo.mindMapData = doc;
          memo.kind = 'mindMap';
        }
        const child = { id: newUUID(), title: '새 세부 항목', subtitle: null, badge: null, timestamp: null, isCollapsed: false, children: [] };
        mutateMMTree(memo.mindMapData.root, targetNode.id, (n) => {
          n.isCollapsed = false;
          if (!Array.isArray(n.children)) n.children = [];
          n.children.push(child);
        });
        state.selectedMindMapNodeId = child.id;
        memo.content = mindMapNodeToOutline(memo.mindMapData.root, 0);
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        closeSheet();
        renderAll(true);
      });

      body.appendChild(mkL('노드 제목'));
      body.appendChild(tIn);
      body.appendChild(mkL('세부 설명 · 수치'));
      body.appendChild(sIn);
      body.appendChild(mkL('배지 태그 (선택)'));
      body.appendChild(bIn);
      body.appendChild(saveBtn);
      body.appendChild(addChildBtn);
    });
  }

  function renderMindMapInto(container, memo) {
    container.innerHTML = '';
    const doc = ensureMindMapDocument(memo);
    const root = doc.root;
    if (!root) return;

    const activeMode = state.mindMapViewMode || doc.layoutStyle || 'radialBalanced';

    // 1. Toolbar
    const toolbar = document.createElement('div');
    toolbar.className = 'studio-toolbar';

    const modeGroup = document.createElement('div');
    modeGroup.className = 'studio-pill-group';
    [
      { id: 'radialBalanced', label: '양방향 맵' },
      { id: 'rightTree', label: '우측 트리' },
      { id: 'mobileCards', label: '모바일 카드' }
    ].forEach((m) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'studio-pill-btn' + (activeMode === m.id ? ' active' : '');
      b.textContent = m.label;
      b.addEventListener('click', () => {
        state.mindMapViewMode = m.id;
        if (m.id !== 'mobileCards' && memo.mindMapData) {
          memo.mindMapData.layoutStyle = m.id;
          memo.updatedAt = new Date().toISOString();
          schedulePersistAndSync([], [memo.id]);
        }
        state.mindMapCenteredForMemoId = null;
        renderMindMapInto(container, memo);
      });
      modeGroup.appendChild(b);
    });
    toolbar.appendChild(modeGroup);

    const expBtn = document.createElement('button');
    expBtn.type = 'button';
    expBtn.className = 'studio-action-chip';
    expBtn.textContent = '모두 펼치기';
    expBtn.addEventListener('click', () => {
      setAllMMCollapsed(root, false, 1, 0);
      if (memo.mindMapData) schedulePersistAndSync([], [memo.id]);
      renderMindMapInto(container, memo);
    });
    toolbar.appendChild(expBtn);

    const colBtn = document.createElement('button');
    colBtn.type = 'button';
    colBtn.className = 'studio-action-chip';
    colBtn.textContent = '1단계만';
    colBtn.addEventListener('click', () => {
      setAllMMCollapsed(root, true, 1, 0);
      if (memo.mindMapData) schedulePersistAndSync([], [memo.id]);
      renderMindMapInto(container, memo);
    });
    toolbar.appendChild(colBtn);

    if (activeMode !== 'mobileCards') {
      const zoomGroup = document.createElement('div');
      zoomGroup.className = 'studio-pill-group';
      const zOut = document.createElement('button');
      zOut.type = 'button';
      zOut.className = 'studio-pill-btn';
      zOut.textContent = '−';
      zOut.addEventListener('click', () => {
        state.mindMapZoom = Math.max(0.45, Math.round((state.mindMapZoom - 0.14) * 100) / 100);
        renderMindMapInto(container, memo);
      });
      const zLbl = document.createElement('button');
      zLbl.type = 'button';
      zLbl.className = 'studio-pill-btn';
      zLbl.textContent = Math.round(state.mindMapZoom * 100) + '%';
      zLbl.addEventListener('click', () => {
        state.mindMapZoom = 0.88;
        state.mindMapCenteredForMemoId = null;
        renderMindMapInto(container, memo);
      });
      const zIn = document.createElement('button');
      zIn.type = 'button';
      zIn.className = 'studio-pill-btn';
      zIn.textContent = '＋';
      zIn.addEventListener('click', () => {
        state.mindMapZoom = Math.min(1.6, Math.round((state.mindMapZoom + 0.14) * 100) / 100);
        renderMindMapInto(container, memo);
      });
      zoomGroup.appendChild(zOut);
      zoomGroup.appendChild(zLbl);
      zoomGroup.appendChild(zIn);
      toolbar.appendChild(zoomGroup);
    }
    container.appendChild(toolbar);

    const mmRemoteBanner = buildRemoteStatusBanner(doc.generatedEngineLabel);
    if (mmRemoteBanner) {
      mmRemoteBanner.style.margin = '10px 12px 0';
      container.appendChild(mmRemoteBanner);
    }

    // 2A. Mobile One-Handed Collapsible Card Tree View
    if (activeMode === 'mobileCards') {
      const scroll = document.createElement('div');
      scroll.className = 'mm-card-tree-scroll';

      const rCard = document.createElement('div');
      rCard.className = 'mm-mobile-root-card';
      rCard.innerHTML = '<h3>' + escapeHtml(root.title || '') + '</h3>' +
        (root.subtitle ? '<p>' + escapeHtml(root.subtitle) + '</p>' : '');
      rCard.addEventListener('click', () => {
        state.selectedMindMapNodeId = root.id;
        renderMindMapInto(container, memo);
      });
      scroll.appendChild(rCard);

      const appendBranchRows = (groupEl, node, depth, color) => {
        const row = document.createElement('div');
        row.className = 'mm-tree-item';
        row.style.paddingLeft = (12 + Math.max(0, depth - 1) * 18) + 'px';
        const dot = document.createElement('span');
        dot.className = 'mm-tree-dot';
        dot.style.background = color;

        const body = document.createElement('div');
        body.className = 'mm-tree-body';
        const badgeHtml = node.badge ? ('<span style="color:' + color + ';font-size:11px;font-weight:800;margin-right:5px;">[' + escapeHtml(node.badge) + ']</span>') : '';
        const tsHtml = node.timestamp ? (' <span style="color:var(--text-muted);font-size:11px;">' + escapeHtml(node.timestamp) + '</span>') : '';
        body.innerHTML =
          '<div class="mm-tree-title">' + badgeHtml + escapeHtml(node.title || '') + tsHtml + '</div>' +
          (node.subtitle ? '<div class="mm-tree-sub">' + escapeHtml(node.subtitle) + '</div>' : '');

        row.appendChild(dot);
        row.appendChild(body);

        const kids = Array.isArray(node.children) ? node.children : [];
        if (kids.length > 0) {
          const tog = document.createElement('button');
          tog.type = 'button';
          tog.className = 'mm-tree-toggle';
          tog.style.background = color;
          tog.textContent = node.isCollapsed ? ('+' + kids.length) : '−';
          tog.addEventListener('click', (e) => {
            e.stopPropagation();
            node.isCollapsed = !node.isCollapsed;
            if (memo.mindMapData) schedulePersistAndSync([], [memo.id]);
            renderMindMapInto(container, memo);
          });
          row.appendChild(tog);
        }
        row.addEventListener('click', () => {
          state.selectedMindMapNodeId = node.id;
          renderMindMapInto(container, memo);
        });
        groupEl.appendChild(row);

        if (!node.isCollapsed && kids.length > 0) {
          kids.forEach((ch) => appendBranchRows(groupEl, ch, depth + 1, color));
        }
      };

      (root.children || []).forEach((branch, bIdx) => {
        const grp = document.createElement('div');
        grp.className = 'mm-tree-group';
        appendBranchRows(grp, branch, 1, getBranchColor(bIdx));
        scroll.appendChild(grp);
      });
      container.appendChild(scroll);
    } else {
      // 2B. 2D Interactive SVG Cubic-Bezier + Positioned Node Canvas
      const layout = computeMindMapLayout(root, activeMode === 'rightTree' ? 'rightTree' : 'radialBalanced');
      const zoom = state.mindMapZoom || 0.88;

      const viewport = document.createElement('div');
      viewport.className = 'mm-canvas-viewport';

      const sizer = document.createElement('div');
      sizer.style.width = Math.round(layout.width * zoom) + 'px';
      sizer.style.height = Math.round(layout.height * zoom) + 'px';
      sizer.style.position = 'relative';

      const scaler = document.createElement('div');
      scaler.className = 'mm-canvas-scaler';
      scaler.style.width = layout.width + 'px';
      scaler.style.height = layout.height + 'px';
      scaler.style.transform = 'scale(' + zoom + ')';

      // SVG Cubic Bezier Connectors
      const svgNS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(svgNS, 'svg');
      svg.setAttribute('class', 'mm-svg-layer');
      svg.setAttribute('width', String(layout.width));
      svg.setAttribute('height', String(layout.height));
      svg.setAttribute('viewBox', '0 0 ' + layout.width + ' ' + layout.height);

      layout.nodes.forEach((item) => {
        if (!item.parentPt) return;
        const sx = item.parentPt.x;
        const sy = item.parentPt.y;
        const ex = item.entryPt.x;
        const ey = item.entryPt.y;
        const dx = (ex - sx) * 0.52;
        const pathEl = document.createElementNS(svgNS, 'path');
        pathEl.setAttribute('d', 'M ' + sx + ' ' + sy + ' C ' + (sx + dx) + ' ' + sy + ', ' + (ex - dx) + ' ' + ey + ', ' + ex + ' ' + ey);
        pathEl.setAttribute('fill', 'none');
        pathEl.setAttribute('stroke', getBranchColor(item.branchIndex));
        pathEl.setAttribute('stroke-width', item.depth === 1 ? '2.6' : '1.75');
        pathEl.setAttribute('stroke-opacity', item.depth === 1 ? '0.85' : '0.62');
        pathEl.setAttribute('stroke-linecap', 'round');
        svg.appendChild(pathEl);
      });
      scaler.appendChild(svg);

      // Node Cards
      layout.nodes.forEach((item) => {
        const box = document.createElement('div');
        const isSel = state.selectedMindMapNodeId && String(state.selectedMindMapNodeId) === String(item.id);
        box.className = 'mm-node-box' +
          (item.depth === 0 ? ' root-node' : '') +
          (item.isLeft ? ' is-left' : '') +
          (isSel ? ' selected' : '');
        box.style.left = Math.round(item.rect.x) + 'px';
        box.style.top = Math.round(item.rect.y) + 'px';
        box.style.width = Math.round(item.rect.width) + 'px';
        box.style.height = Math.round(item.rect.height) + 'px';

        const color = getBranchColor(item.branchIndex);
        if (item.depth === 0) {
          box.innerHTML =
            '<div class="mm-node-title">' + escapeHtml(item.node.title || '') + '</div>' +
            (item.node.subtitle ? '<div class="mm-node-sub">' + escapeHtml(item.node.subtitle) + '</div>' : '');
        } else {
          box.style.borderColor = isSel ? color : (color + '55');
          const bar = document.createElement('div');
          bar.className = 'mm-node-accent-bar';
          bar.style.background = color;

          const inner = document.createElement('div');
          inner.className = 'mm-node-inner';
          let badgesHtml = '';
          if (item.node.badge || item.node.timestamp) {
            badgesHtml = '<div class="mm-node-badges">' +
              (item.node.badge ? '<span class="mm-node-badge-pill" style="background:' + color + '24;color:' + color + ';">' + escapeHtml(item.node.badge) + '</span>' : '') +
              (item.node.timestamp ? '<span style="color:var(--text-muted);">' + escapeHtml(item.node.timestamp) + '</span>' : '') +
              '</div>';
          }
          inner.innerHTML =
            badgesHtml +
            '<div class="mm-node-title">' + escapeHtml(item.node.title || '') + '</div>' +
            (item.node.subtitle ? '<div class="mm-node-sub">' + escapeHtml(item.node.subtitle) + '</div>' : '');

          box.appendChild(bar);
          box.appendChild(inner);

          const kids = Array.isArray(item.node.children) ? item.node.children : [];
          if (kids.length > 0) {
            const pill = document.createElement('button');
            pill.type = 'button';
            pill.className = 'mm-collapse-pill';
            pill.style.background = color;
            pill.textContent = item.node.isCollapsed ? ('+' + kids.length) : '−';
            pill.addEventListener('click', (e) => {
              e.stopPropagation();
              item.node.isCollapsed = !item.node.isCollapsed;
              if (memo.mindMapData) schedulePersistAndSync([], [memo.id]);
              renderMindMapInto(container, memo);
            });
            box.appendChild(pill);
          }
        }

        box.addEventListener('click', (e) => {
          e.stopPropagation();
          state.selectedMindMapNodeId = item.id;
          renderMindMapInto(container, memo);
        });
        scaler.appendChild(box);
      });

      sizer.appendChild(scaler);
      viewport.appendChild(sizer);

      // Two-finger Pinch-to-Zoom on Mobile
      let pinchStartDist = 0;
      let pinchStartZoom = zoom;
      viewport.addEventListener('touchstart', (e) => {
        if (e.touches && e.touches.length === 2) {
          const dx = e.touches[0].clientX - e.touches[1].clientX;
          const dy = e.touches[0].clientY - e.touches[1].clientY;
          pinchStartDist = Math.hypot(dx, dy);
          pinchStartZoom = state.mindMapZoom || 0.88;
        }
      }, { passive: true });
      viewport.addEventListener('touchmove', (e) => {
        if (e.touches && e.touches.length === 2 && pinchStartDist > 10) {
          const dx = e.touches[0].clientX - e.touches[1].clientX;
          const dy = e.touches[0].clientY - e.touches[1].clientY;
          const ratio = Math.hypot(dx, dy) / pinchStartDist;
          const nextZ = Math.max(0.45, Math.min(1.6, Math.round(pinchStartZoom * ratio * 100) / 100));
          if (Math.abs(nextZ - state.mindMapZoom) >= 0.04) {
            state.mindMapZoom = nextZ;
            scaler.style.transform = 'scale(' + nextZ + ')';
            sizer.style.width = Math.round(layout.width * nextZ) + 'px';
            sizer.style.height = Math.round(layout.height * nextZ) + 'px';
          }
        }
      }, { passive: true });

      container.appendChild(viewport);

      if (state.mindMapCenteredForMemoId !== memo.id) {
        state.mindMapCenteredForMemoId = memo.id;
        requestAnimationFrame(() => {
          const cx = layout.rootCenter.x * zoom - viewport.clientWidth / 2;
          const cy = layout.rootCenter.y * zoom - viewport.clientHeight / 2;
          viewport.scrollLeft = Math.max(0, cx);
          viewport.scrollTop = Math.max(0, cy);
        });
      }
    }

    // 3. Bottom Selected Node Inspector & Edit Bar
    const selNode = findMMNode(root, state.selectedMindMapNodeId) || root;
    const inspector = document.createElement('div');
    inspector.className = 'mm-inspector-bar';
    const txtDiv = document.createElement('div');
    txtDiv.className = 'mm-inspector-text';
    txtDiv.innerHTML = '<strong>' + escapeHtml(selNode.title || '') + '</strong>' +
      (selNode.subtitle ? ' <span style="color:var(--text-secondary);">— ' + escapeHtml(selNode.subtitle) + '</span>' : '');
    inspector.appendChild(txtDiv);

    if (!memo.isTrashed) {
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'studio-action-chip';
      editBtn.textContent = '✏️ 노드 편집';
      editBtn.addEventListener('click', () => openMindMapNodeEditSheet(memo, doc, selNode));
      inspector.appendChild(editBtn);
    }
    container.appendChild(inspector);
  }

  function renderDetailPane(preserveActiveInput) {
    const detailPane = document.getElementById('detail-pane');
    const listPane = document.getElementById('list-pane');
    const isMobile = isMobileLayout();

    if (isMobile) {
      if (state.mobileView === 'detail' && state.selectedMemoId) {
        detailPane.classList.remove('mobile-hidden');
        listPane.classList.add('mobile-hidden');
      } else {
        detailPane.classList.add('mobile-hidden');
        listPane.classList.remove('mobile-hidden');
      }
    } else {
      detailPane.classList.remove('mobile-hidden');
      listPane.classList.remove('mobile-hidden');
    }

    const memo = state.memos.find((m) => m.id === state.selectedMemoId) || null;
    const emptyState = document.getElementById('detail-empty-state');
    const workspace = document.getElementById('detail-workspace');
    const metaBar = document.getElementById('detail-meta-bar');
    const trashBanner = document.getElementById('trash-banner');

    if (!memo) {
      emptyState.classList.remove('hidden');
      workspace.classList.add('hidden');
      metaBar.classList.add('hidden');
      trashBanner.classList.add('hidden');
      return;
    }

    emptyState.classList.add('hidden');
    workspace.classList.remove('hidden');
    metaBar.classList.remove('hidden');

    if (memo.isTrashed) trashBanner.classList.remove('hidden');
    else trashBanner.classList.add('hidden');

    document.getElementById('detail-theme-accent').style.background = getThemeColor(memo.theme);
    document.getElementById('detail-folder-label').textContent = getFolderBreadcrumb(memo.folderId);

    const starBtn = document.getElementById('btn-toggle-star');
    starBtn.textContent = memo.isStarred ? '★' : '☆';
    starBtn.style.color = memo.isStarred ? '#eab308' : 'inherit';

    // Theme dots
    const dotsWrap = document.getElementById('theme-dots-bar');
    dotsWrap.innerHTML = '';
    THEMES.forEach((t) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'theme-dot-btn' + (memo.theme === t.id ? ' active' : '');
      b.style.background = t.color;
      b.title = t.label;
      b.addEventListener('click', () => {
        if (memo.isTrashed) return;
        memo.theme = t.id;
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        renderDetailPane(true);
        renderMemoList();
      });
      dotsWrap.appendChild(b);
    });

    const visualKind = getVisualKind(memo);
    const activeTab = getEffectiveTabFor(memo); // 'visual' | 'markdown' | 'raw'

    const btnCreateSlides = document.getElementById('btn-create-slides');
    if (btnCreateSlides) {
      btnCreateSlides.classList.toggle('hidden', Boolean(memo.isTrashed));
      btnCreateSlides.textContent = visualKind === 'slideDeck' ? '📊 슬라이드 재생성' : '📊 슬라이드 만들기';
    }

    const btnVisual = document.getElementById('btn-mode-visual');
    const btnMd = document.getElementById('btn-mode-markdown');
    const btnRaw = document.getElementById('btn-mode-raw');

    if (visualKind) {
      btnVisual.classList.remove('hidden');
      btnVisual.textContent = visualKind === 'slideDeck' ? '📊 슬라이드' : '🧠 마인드맵';
      btnVisual.classList.toggle('active', activeTab === 'visual');
      btnMd.textContent = '마크다운';
    } else {
      btnVisual.classList.add('hidden');
      btnVisual.classList.remove('active');
      btnMd.textContent = '마크다운 보기';
    }
    btnMd.classList.toggle('active', activeTab === 'markdown');
    btnRaw.classList.toggle('active', activeTab === 'raw');

    const titleInput = document.getElementById('memo-title-input');
    const hasExplicitTitle = Boolean((memo.title || '').trim());
    const startsWithH1 = (memo.content || '').trim().startsWith('# ');

    if (activeTab === 'visual' || (activeTab === 'markdown' && !hasExplicitTitle && startsWithH1)) {
      titleInput.classList.add('hidden');
    } else {
      titleInput.classList.remove('hidden');
      if (!preserveActiveInput || document.activeElement !== titleInput) {
        titleInput.value = memo.title || '';
      }
      titleInput.disabled = Boolean(memo.isTrashed);
    }

    const slideView = document.getElementById('slide-deck-view');
    const mindView = document.getElementById('mind-map-view');
    const mdView = document.getElementById('markdown-render-view');
    const rawWrap = document.getElementById('raw-editor-wrap');
    const textarea = document.getElementById('memo-content-textarea');

    slideView.classList.add('hidden');
    mindView.classList.add('hidden');
    mdView.classList.add('hidden');
    rawWrap.classList.add('hidden');

    let activeSurfaceEl = null;
    if (activeTab === 'visual' && visualKind === 'slideDeck') {
      slideView.classList.remove('hidden');
      renderSlideDeckInto(slideView, memo);
      activeSurfaceEl = slideView;
    } else if (activeTab === 'visual' && visualKind === 'mindMap') {
      mindView.classList.remove('hidden');
      renderMindMapInto(mindView, memo);
      activeSurfaceEl = mindView;
    } else if (activeTab === 'markdown') {
      mdView.classList.remove('hidden');
      renderMarkdownInto(mdView, memo.content, memo.isTrashed, memo.id);
      activeSurfaceEl = mdView;
    } else {
      rawWrap.classList.remove('hidden');
      textarea.disabled = Boolean(memo.isTrashed);
      if (!preserveActiveInput || document.activeElement !== textarea) {
        textarea.value = memo.content || '';
      }
    }

    const qTrim = (state.searchQuery || '').trim();
    if (qTrim && activeSurfaceEl) {
      state.activeDocTotalHits = applyDomSearchHighlights(activeSurfaceEl, qTrim, state.activeSearchHitIndex, state.shouldScrollToHit);
      state.shouldScrollToHit = false;
    } else if (qTrim && activeTab === 'raw') {
      state.activeDocTotalHits = highlightOrSelectRawTextareaMatch(textarea, qTrim, state.activeSearchHitIndex, state.shouldScrollToHit);
      state.shouldScrollToHit = false;
    } else {
      state.activeDocTotalHits = qTrim ? countMemoOccurrences(memo, qTrim) : 0;
    }

    document.getElementById('memo-updated-label').textContent = '수정: ' + formatShortDate(memo.updatedAt);
    document.getElementById('memo-char-count').textContent = (memo.content || '').length + '자';
    if (activeTab === 'visual') {
      document.getElementById('btn-footer-toggle-mode').textContent = '마크다운 보기로 전환';
    } else if (activeTab === 'markdown') {
      document.getElementById('btn-footer-toggle-mode').textContent = visualKind ? ((visualKind === 'slideDeck' ? '슬라이드 뷰' : '마인드맵 뷰') + '로 전환') : '원문·편집으로 전환';
    } else {
      document.getElementById('btn-footer-toggle-mode').textContent = visualKind ? ((visualKind === 'slideDeck' ? '슬라이드 뷰' : '마인드맵 뷰') + '로 전환') : '마크다운 보기로 전환';
    }
    syncUnifiedSearchUI();
  }

  // --- Unified Single Search Bar ('모든 메모' vs '선택 메모') & DOM Highlighter ---
  function applyDomSearchHighlights(rootEl, rawQuery, targetOrdinal, shouldScroll) {
    const q = String(rawQuery || '').trim();
    if (!rootEl || !q) return 0;
    const lowQ = q.toLowerCase();
    const textNodes = [];
    const walker = document.createTreeWalker(rootEl, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        const p = node.parentElement;
        if (!p) return NodeFilter.FILTER_REJECT;
        const tag = p.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'BUTTON' || tag === 'TEXTAREA' || tag === 'INPUT' || p.closest('.studio-toolbar') || p.closest('.remote-build-banner')) {
          return NodeFilter.FILTER_REJECT;
        }
        return node.nodeValue.toLowerCase().indexOf(lowQ) !== -1 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    });
    let curNode = walker.nextNode();
    while (curNode) {
      textNodes.push(curNode);
      curNode = walker.nextNode();
    }

    const marks = [];
    textNodes.forEach((tNode) => {
      const txt = tNode.nodeValue;
      const low = txt.toLowerCase();
      const frag = document.createDocumentFragment();
      let pos = 0;
      while (pos < txt.length) {
        const idx = low.indexOf(lowQ, pos);
        if (idx === -1) {
          frag.appendChild(document.createTextNode(txt.slice(pos)));
          break;
        }
        if (idx > pos) {
          frag.appendChild(document.createTextNode(txt.slice(pos, idx)));
        }
        const mark = document.createElement('mark');
        mark.className = 'search-hit';
        mark.textContent = txt.slice(idx, idx + q.length);
        marks.push(mark);
        frag.appendChild(mark);
        pos = idx + Math.max(1, q.length);
      }
      if (tNode.parentNode) {
        tNode.parentNode.replaceChild(frag, tNode);
      }
    });

    if (!marks.length) return 0;
    const normIdx = ((targetOrdinal % marks.length) + marks.length) % marks.length;
    state.activeSearchHitIndex = normIdx;
    const activeMark = marks[normIdx];
    activeMark.classList.add('current');
    if (shouldScroll) {
      requestAnimationFrame(() => {
        try { activeMark.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' }); } catch (_) {}
      });
    }
    return marks.length;
  }

  function highlightOrSelectRawTextareaMatch(textarea, rawQuery, targetOrdinal, shouldScroll) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!textarea || !q) return 0;
    const val = (textarea.value || '').toLowerCase();
    const offsets = [];
    let pos = 0;
    while (pos < val.length) {
      const idx = val.indexOf(q, pos);
      if (idx === -1) break;
      offsets.push(idx);
      pos = idx + Math.max(1, q.length);
    }
    if (!offsets.length) return 0;
    const normIdx = ((targetOrdinal % offsets.length) + offsets.length) % offsets.length;
    state.activeSearchHitIndex = normIdx;
    if (shouldScroll && document.activeElement !== document.getElementById('search-input')) {
      const start = offsets[normIdx];
      try {
        textarea.focus();
        textarea.setSelectionRange(start, start + q.length);
      } catch (_) {}
    }
    return offsets.length;
  }

  function syncUnifiedSearchDockPlacement() {
    const shell = document.getElementById('unified-search-shell');
    const listSlot = document.getElementById('list-search-slot');
    const detailSlot = document.getElementById('detail-search-slot');
    const detailToggleBtn = document.getElementById('btn-detail-search-toggle');
    if (!shell || !listSlot || !detailSlot) return;

    const onMobileDetail = isMobileLayout() && state.mobileView === 'detail' && Boolean(state.selectedMemoId);
    if (onMobileDetail && state.detailSearchDocked) {
      detailSlot.classList.remove('hidden');
      if (shell.parentElement !== detailSlot) detailSlot.appendChild(shell);
    } else {
      detailSlot.classList.add('hidden');
      if (shell.parentElement !== listSlot) listSlot.appendChild(shell);
    }
    if (detailToggleBtn) {
      detailToggleBtn.classList.toggle('search-active', Boolean((onMobileDetail && state.detailSearchDocked) || (state.searchQuery || '').trim()));
    }
  }

  function syncUnifiedSearchUI() {
    syncUnifiedSearchDockPlacement();
    const shell = document.getElementById('unified-search-shell');
    const scopeBtn = document.getElementById('btn-search-scope');
    const scopeIcon = document.getElementById('search-scope-icon');
    const scopeLbl = document.getElementById('search-scope-label');
    const searchInput = document.getElementById('search-input');
    const inlineMeta = document.getElementById('search-inline-meta');
    const hitBadge = document.getElementById('search-hit-badge');
    const stepBtns = document.getElementById('search-step-btns');
    const clearBtn = document.getElementById('btn-clear-search');
    const popover = document.getElementById('search-scope-popover');
    if (!shell || !scopeBtn || !searchInput) return;

    const isSelectedScope = state.searchScope === 'selected';
    const qTrim = (state.searchQuery || '').trim();
    const multiCnt = state.isMultiSelectMode ? Object.keys(state.multiSelectedIds).length : 0;
    const activeMemo = state.memos.find((m) => m.id === state.selectedMemoId) || null;

    shell.classList.toggle('scope-all', !isSelectedScope);
    shell.classList.toggle('scope-selected', isSelectedScope);
    shell.classList.toggle('has-query', Boolean(qTrim));

    scopeBtn.classList.toggle('scope-all', !isSelectedScope);
    scopeBtn.classList.toggle('scope-selected', isSelectedScope);
    scopeBtn.setAttribute('aria-expanded', state.searchScopePopoverOpen ? 'true' : 'false');
    if (scopeIcon) scopeIcon.textContent = isSelectedScope ? '🎯' : '🌐';
    if (scopeLbl) {
      scopeLbl.textContent = isSelectedScope
        ? (multiCnt > 1 ? ('선택 메모 (' + multiCnt + ')') : '선택 메모')
        : '모든 메모';
    }

    if (!isSelectedScope) {
      searchInput.placeholder = state.selectedFilter === 'trash' ? '휴지통 전체 메모 검색...' : '모든 메모 통합 검색...';
    } else if (multiCnt > 1) {
      searchInput.placeholder = '선택한 ' + multiCnt + '개 메모 내 검색...';
    } else if (activeMemo) {
      const shortT = getDisplayTitle(activeMemo);
      const clipped = shortT.length > 14 ? (shortT.slice(0, 14).trim() + '…') : shortT;
      searchInput.placeholder = '"' + clipped + '" 내 검색...';
    } else {
      searchInput.placeholder = '먼저 메모를 열거나 선택한 뒤 검색...';
    }

    if (document.activeElement !== searchInput && searchInput.value !== state.searchQuery) {
      searchInput.value = state.searchQuery;
    }

    const selTitleEl = document.getElementById('scope-opt-selected-title');
    const selDescEl = document.getElementById('scope-opt-selected-desc');
    if (selTitleEl) {
      selTitleEl.textContent = multiCnt > 1 ? ('선택 메모 (' + multiCnt + '개 체크됨)') : '선택 메모';
    }
    if (selDescEl) {
      selDescEl.textContent = multiCnt > 1
        ? ('현재 다중 선택한 ' + multiCnt + '개 메모 안에서만 집중 검색')
        : (activeMemo ? ('현재 열려 있는 "' + getDisplayTitle(activeMemo).slice(0, 18) + '" 내부만 검색') : '열람 중이거나 다중 선택한 메모 내부만 집중 검색');
    }

    if (popover) {
      popover.classList.toggle('hidden', !state.searchScopePopoverOpen);
      popover.querySelectorAll('.scope-option-card').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-scope') === state.searchScope);
      });
    }

    const onMobileDetailDocked = isMobileLayout() && state.mobileView === 'detail' && state.detailSearchDocked;
    if (clearBtn) {
      clearBtn.classList.toggle('hidden', !qTrim && !onMobileDetailDocked);
    }

    if (inlineMeta && hitBadge && stepBtns) {
      if (!qTrim) {
        inlineMeta.classList.add('hidden');
      } else {
        inlineMeta.classList.remove('hidden');
        const showDocNavigator = isSelectedScope && multiCnt <= 1 && Boolean(activeMemo);
        if (showDocNavigator) {
          const total = state.activeDocTotalHits || 0;
          const cur = total > 0 ? ((state.activeSearchHitIndex % total) + 1) : 0;
          hitBadge.textContent = total > 0 ? (cur + ' / ' + total) : '0건';
          stepBtns.classList.toggle('hidden', total <= 1);
        } else {
          const matchedListCount = getFilteredMemos().length;
          hitBadge.textContent = matchedListCount + '건';
          stepBtns.classList.add('hidden');
        }
      }
    }
  }

  function setSearchScope(nextScope) {
    const normalized = nextScope === 'selected' ? 'selected' : 'all';
    state.searchScope = normalized;
    state.searchScopePopoverOpen = false;
    state.activeSearchHitIndex = 0;
    state.shouldScrollToHit = Boolean((state.searchQuery || '').trim());

    if (normalized === 'all' && isMobileLayout() && state.mobileView === 'detail' && (state.searchQuery || '').trim()) {
      state.mobileView = 'list';
      state.detailSearchDocked = false;
    }
    renderAll(true);
    const searchInput = document.getElementById('search-input');
    if (searchInput) searchInput.focus();
  }

  function stepActiveSearchMatch(delta) {
    const memo = state.memos.find((m) => m.id === state.selectedMemoId);
    const qTrim = (state.searchQuery || '').trim();
    if (!memo || !qTrim) return;

    const vKind = getVisualKind(memo);
    const curTab = getEffectiveTabFor(memo);
    if (curTab === 'visual' && vKind === 'slideDeck') {
      const doc = ensureSlideDeckDocument(memo);
      const slides = doc.slides || [];
      const totalOnSlide = state.activeDocTotalHits || 0;
      const nextOrd = state.activeSearchHitIndex + delta;
      if (totalOnSlide === 0 || nextOrd < 0 || nextOrd >= totalOnSlide) {
        const curSlide = typeof state.slideIndexByMemo[memo.id] === 'number' ? state.slideIndexByMemo[memo.id] : 0;
        const lowQ = qTrim.toLowerCase();
        for (let step = 1; step <= slides.length; step++) {
          const cand = ((curSlide + (delta >= 0 ? step : -step)) % slides.length + slides.length) % slides.length;
          const sl = slides[cand];
          const slText = [sl.categoryTag, sl.headlineTitle, sl.governingTakeaway, sl.businessActionTip].concat(sl.keyBullets || []).join(' ').toLowerCase();
          if (slText.indexOf(lowQ) !== -1) {
            state.slideIndexByMemo[memo.id] = cand;
            state.activeSearchHitIndex = delta >= 0 ? 0 : 9999;
            state.shouldScrollToHit = true;
            renderDetailPane(true);
            return;
          }
        }
      }
    }

    const total = state.activeDocTotalHits || 0;
    if (total <= 0) return;
    state.activeSearchHitIndex = ((state.activeSearchHitIndex + delta) % total + total) % total;
    state.shouldScrollToHit = true;
    renderDetailPane(true);
  }

  function renderAll(preserveActiveInput) {
    applyTheme();
    renderSidebar();
    renderMemoList();
    renderDetailPane(Boolean(preserveActiveInput));
    syncUnifiedSearchUI();
  }

  // --- Bottom Sheets & Modals ---
  function openDrawer() {
    document.getElementById('sidebar-drawer').classList.add('open');
    document.getElementById('drawer-backdrop').classList.remove('hidden');
  }

  function closeDrawer() {
    document.getElementById('sidebar-drawer').classList.remove('open');
    document.getElementById('drawer-backdrop').classList.add('hidden');
  }

  function openSheet(title, buildFn) {
    const backdrop = document.getElementById('sheet-backdrop');
    const body = document.getElementById('sheet-body');
    document.getElementById('sheet-title').textContent = title;
    body.innerHTML = '';
    buildFn(body);
    backdrop.classList.remove('hidden');
  }

  function closeSheet() {
    document.getElementById('sheet-backdrop').classList.add('hidden');
  }

  function addSheetButton(container, label, rightBadge, isDanger, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sheet-item-btn' + (isDanger ? ' danger' : '');
    btn.innerHTML = '<span>' + escapeHtml(label) + '</span>' + (rightBadge ? '<span>' + escapeHtml(rightBadge) + '</span>' : '');
    btn.addEventListener('click', () => {
      closeSheet();
      onClick();
    });
    container.appendChild(btn);
  }

  function openFolderPickerSheet(memo) {
    if (!memo) return;
    openSheet('📁 폴더 이동', (body) => {
      addSheetButton(body, '📄 미분류', !memo.folderId ? '✓ 현재' : '', false, () => {
        memo.folderId = null;
        memo.isTrashed = false;
        memo.updatedAt = new Date().toISOString();
        schedulePersistAndSync([], [memo.id]);
        renderAll(true);
      });

      flattenFolders(null, 0).forEach((item) => {
        const prefix = item.depth > 0 ? '　'.repeat(item.depth) + '↳ ' : '';
        const isCurrent = memo.folderId && memo.folderId.toLowerCase() === item.folder.id.toLowerCase();
        addSheetButton(body, prefix + '📁 ' + item.folder.name, isCurrent ? '✓ 현재' : '', false, () => {
          memo.folderId = item.folder.id;
          memo.isTrashed = false;
          memo.updatedAt = new Date().toISOString();
          schedulePersistAndSync([], [memo.id]);
          renderAll(true);
        });
      });

      addSheetButton(body, '＋ 새 폴더 만들어 이동...', '', false, () => {
        const name = window.prompt('새 폴더 이름:', '새 폴더');
        if (!name || !name.trim()) return;
        const now = new Date().toISOString();
        const folder = {
          id: newUUID(),
          name: name.trim(),
          parentId: memo.folderId || null,
          sortOrder: getChildFolders(memo.folderId || null).length * 10,
          createdAt: now,
          updatedAt: now
        };
        state.folders.push(folder);
        memo.folderId = folder.id;
        memo.updatedAt = now;
        schedulePersistAndSync([folder.id], [memo.id]);
        renderAll(true);
      });
    });
  }

  function openMemoOptionsSheet(memo) {
    if (!memo) return;
    openSheet('메모 작업 메뉴', (body) => {
      const visualKind = getVisualKind(memo);
      const activeTab = getEffectiveTabFor(memo);
      if (!memo.isTrashed) {
        addSheetButton(body, '📊 슬라이드 덱 · 마인드맵 만들기...', '모바일 즉시 / Mac AI', false, () => {
          openCreateVisualMemoSheet(memo);
        });
      }
      if (visualKind) {
        addSheetButton(body, visualKind === 'slideDeck' ? '📊 슬라이드 뷰로 보기' : '🧠 마인드맵 뷰로 보기', activeTab === 'visual' ? '✓ 현재' : '', false, () => {
          setMemoMode('visual');
        });
      } else if ((memo.content || '').trim()) {
        addSheetButton(body, '🧠 이 메모를 마인드맵 뷰로 보기', '', false, () => {
          state.adhocMindMapMemoIds[memo.id] = true;
          setMemoMode('visual');
        });
      }
      addSheetButton(body, activeTab === 'raw' ? '📖 마크다운 적용 보기로 전환' : '✏️ 원문 보기·편집 모드로 전환', '', false, () => {
        setMemoMode(activeTab === 'raw' ? 'markdown' : 'raw');
      });

      addSheetButton(body, '📋 전체 본문 클립보드 복사', '', false, () => {
        copyTextToClipboard((memo.title ? memo.title + '\n\n' : '') + (memo.content || ''), () => {
          showToast('📋 메모 본문이 복사되었습니다.');
        });
      });

      if (!memo.isTrashed) {
        addSheetButton(body, '📁 다른 폴더로 이동...', getFolderBreadcrumb(memo.folderId), false, () => {
          openFolderPickerSheet(memo);
        });

        addSheetButton(body, '📑 이 메모 복제', '', false, () => {
          const now = new Date().toISOString();
          const copy = Object.assign({}, memo, {
            id: newUUID(),
            title: memo.title ? memo.title + ' (복사본)' : '',
            createdAt: now,
            updatedAt: now
          });
          state.memos.unshift(copy);
          state.selectedMemoId = copy.id;
          schedulePersistAndSync([], [copy.id]);
          renderAll(false);
          showToast('메모가 복제되었습니다.');
        });

        addSheetButton(body, '🗑️ 휴지통으로 이동', '', true, () => {
          memo.isTrashed = true;
          memo.updatedAt = new Date().toISOString();
          schedulePersistAndSync([], [memo.id]);
          if (window.innerWidth < 820) state.mobileView = 'list';
          renderAll(false);
          showToast('휴지통으로 이동했습니다.');
        });
      } else {
        addSheetButton(body, '↩️ 메모 복원', '', false, () => {
          memo.isTrashed = false;
          memo.updatedAt = new Date().toISOString();
          schedulePersistAndSync([], [memo.id]);
          renderAll(false);
          showToast('메모가 복원되었습니다.');
        });
        addSheetButton(body, '❌ 영구 삭제 (복원 불가)', '', true, () => {
          if (window.confirm('이 메모를 완전히 영구 삭제하시겠습니까?')) {
            permanentDeleteMemo(memo.id);
          }
        });
      }
    });
  }

  // --- Folder Hierarchy Move, Multi-Folder Move & Sibling Reorder ---
  function canMoveFolderToParent(folderId, targetParentId) {
    if (!folderId) return false;
    if (!targetParentId) return true;
    const blocked = getAllDescendantFolderIds(folderId);
    return !blocked.has(String(targetParentId).toLowerCase());
  }

  function normalizeTopLevelMovingFolders(foldersList) {
    const movingSet = new Set(foldersList.map((f) => f.id.toLowerCase()));
    return foldersList.filter((f) => {
      let cur = f.parentId;
      const visited = new Set();
      while (cur && !visited.has(cur.toLowerCase())) {
        const low = cur.toLowerCase();
        if (movingSet.has(low)) return false;
        visited.add(low);
        const pf = getFolder(cur);
        cur = pf ? pf.parentId : null;
      }
      return true;
    });
  }

  function moveFoldersToParent(foldersToMove, targetParentId) {
    const topFolders = normalizeTopLevelMovingFolders(foldersToMove || [])
      .filter((f) => canMoveFolderToParent(f.id, targetParentId));
    if (!topFolders.length) {
      showToast('⚠️ 선택한 폴더의 하위 폴더 안으로는 이동할 수 없습니다.');
      return;
    }
    const targetLow = targetParentId ? String(targetParentId).toLowerCase() : null;
    const allAlreadyThere = topFolders.every((f) => {
      const curLow = f.parentId ? String(f.parentId).toLowerCase() : null;
      return curLow === targetLow;
    });
    if (allAlreadyThere) {
      showToast('이미 해당 위치에 있는 폴더입니다.');
      return;
    }

    const movingLowSet = new Set(topFolders.map((f) => f.id.toLowerCase()));
    const existingSiblings = getChildFolders(targetParentId || null)
      .filter((s) => !movingLowSet.has(s.id.toLowerCase()));
    const ordered = existingSiblings.concat(topFolders);
    const now = new Date().toISOString();
    const touchedIds = [];

    ordered.forEach((f, idx) => {
      const nextRank = idx * 10;
      const isMoved = movingLowSet.has(f.id.toLowerCase());
      if (isMoved || f.sortOrder !== nextRank) {
        if (isMoved) f.parentId = targetParentId || null;
        f.sortOrder = nextRank;
        f.updatedAt = now;
        touchedIds.push(f.id);
      }
    });

    if (targetParentId) {
      let cur = targetParentId;
      const seen = new Set();
      while (cur && !seen.has(cur.toLowerCase())) {
        seen.add(cur.toLowerCase());
        const pf = getFolder(cur);
        if (pf) state.expandedFolders[pf.id] = true;
        cur = pf ? pf.parentId : null;
      }
    }

    state.isFolderSelectMode = false;
    state.selectedFolderIds = {};
    persistUINow();
    schedulePersistAndSync(touchedIds, []);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(true);

    const destName = targetParentId ? ('"' + (getFolder(targetParentId)?.name || '상위 폴더') + '" 하위') : '최상위(루트)';
    const subject = topFolders.length === 1 ? ('"' + topFolders[0].name + '" 폴더') : (topFolders.length + '개 폴더');
    showToast('📂 ' + subject + '를 ' + destName + '(으)로 이동했습니다.');
  }

  function reorderFolderAmongSiblings(folder, delta) {
    if (!folder) return;
    const siblings = getChildFolders(folder.parentId || null);
    const idx = siblings.findIndex((s) => s.id.toLowerCase() === folder.id.toLowerCase());
    const targetIdx = idx + delta;
    if (idx < 0 || targetIdx < 0 || targetIdx >= siblings.length) return;

    const swapped = siblings.slice();
    const tmp = swapped[idx];
    swapped[idx] = swapped[targetIdx];
    swapped[targetIdx] = tmp;

    const now = new Date().toISOString();
    const touchedIds = [];
    swapped.forEach((f, i) => {
      const nextRank = i * 10;
      if (f.sortOrder !== nextRank || f.id === folder.id) {
        f.sortOrder = nextRank;
        f.updatedAt = now;
        touchedIds.push(f.id);
      }
    });

    schedulePersistAndSync(touchedIds, []);
    if (isSyncConfigured()) syncWithSupabase(false);
    renderAll(true);
    showToast((delta < 0 ? '⬆️ ' : '⬇️ ') + '"' + folder.name + '" 폴더 순서를 변경했습니다.');
  }

  function openFolderParentPickerSheet(foldersToMove) {
    const topFolders = normalizeTopLevelMovingFolders(foldersToMove || []);
    if (!topFolders.length) return;
    const isSingle = topFolders.length === 1;
    const singleFolder = topFolders[0];
    const sheetTitle = isSingle
      ? ('📂 "' + singleFolder.name + '" 폴더 위치 이동')
      : ('📂 ' + topFolders.length + '개 폴더 일괄 위치 이동');

    const blockedIds = new Set();
    topFolders.forEach((f) => {
      getAllDescendantFolderIds(f.id).forEach((dId) => blockedIds.add(dId));
    });

    openSheet(sheetTitle, (body) => {
      const hint = document.createElement('p');
      hint.className = 'hint-box';
      hint.style.marginBottom = '10px';
      hint.textContent = isSingle
        ? ('현재 위치: ' + (singleFolder.parentId ? ('📁 ' + getFolderBreadcrumb(singleFolder.parentId) + ' 하위') : '🏠 최상위(루트) 폴더'))
        : ('선택한 ' + topFolders.length + '개 폴더(하위 폴더·메모 포함)를 이동할 상위 위치를 선택하세요.');
      body.appendChild(hint);

      const allAtRoot = topFolders.every((f) => !f.parentId);
      addSheetButton(body, '🏠 최상위(루트) 폴더로 이동', allAtRoot ? '✓ 현재 위치' : '가장 바깥 계층', false, () => {
        moveFoldersToParent(topFolders, null);
      });

      flattenFolders(null, 0).forEach((item) => {
        if (blockedIds.has(item.folder.id.toLowerCase())) return;
        const prefix = item.depth > 0 ? '　'.repeat(item.depth) + '↳ ' : '';
        const isCurrentParent = isSingle && singleFolder.parentId && singleFolder.parentId.toLowerCase() === item.folder.id.toLowerCase();
        addSheetButton(body, prefix + '📁 ' + item.folder.name, isCurrentParent ? '✓ 현재 상위' : '이 안으로 이동', false, () => {
          moveFoldersToParent(topFolders, item.folder.id);
        });
      });

      addSheetButton(body, '＋ 새 상위 폴더 만들어 그 안으로 이동...', '', false, () => {
        const name = window.prompt('새 상위 폴더 이름:', '새 폴더');
        if (!name || !name.trim()) return;
        const now = new Date().toISOString();
        const newParent = {
          id: newUUID(),
          name: name.trim(),
          parentId: null,
          sortOrder: getChildFolders(null).length * 10,
          createdAt: now,
          updatedAt: now
        };
        state.folders.push(newParent);
        schedulePersistAndSync([newParent.id], []);
        moveFoldersToParent(topFolders, newParent.id);
      });
    });
  }

  function toggleFolderSelectMode() {
    if (state.isFolderSelectMode) {
      state.isFolderSelectMode = false;
      state.selectedFolderIds = {};
    } else {
      state.isFolderSelectMode = true;
      state.selectedFolderIds = {};
    }
    renderSidebar();
  }

  function openMoveSelectedFoldersAction() {
    const selected = state.folders.filter((f) => Boolean(state.selectedFolderIds[f.id]));
    if (!selected.length) {
      showToast('이동할 폴더를 먼저 선택해 주세요.');
      return;
    }
    openFolderParentPickerSheet(selected);
  }

  function openFolderManageSheet(folder) {
    if (!folder) return;
    const siblings = getChildFolders(folder.parentId || null);
    const sibIdx = siblings.findIndex((s) => s.id.toLowerCase() === folder.id.toLowerCase());
    const parentLabel = folder.parentId ? ('상위: ' + (getFolder(folder.parentId)?.name || '')) : '최상위 폴더';

    openSheet('📁 "' + folder.name + '" 폴더 이동 · 관리', (body) => {
      addSheetButton(body, '📂 폴더 위치 이동 (상위 폴더 변경 / 최상위로)...', parentLabel, false, () => {
        openFolderParentPickerSheet([folder]);
      });
      if (sibIdx > 0) {
        addSheetButton(body, '⬆️ 폴더 순서 위로 이동', (sibIdx + 1) + ' / ' + siblings.length, false, () => {
          reorderFolderAmongSiblings(folder, -1);
        });
      }
      if (sibIdx >= 0 && sibIdx < siblings.length - 1) {
        addSheetButton(body, '⬇️ 폴더 순서 아래로 이동', (sibIdx + 1) + ' / ' + siblings.length, false, () => {
          reorderFolderAmongSiblings(folder, 1);
        });
      }
      addSheetButton(body, '＋ 안에 하위 폴더 만들기', '', false, () => {
        createFolderPrompt(folder.id);
      });
      addSheetButton(body, '✏️ 폴더 이름 변경', '', false, () => {
        renameFolderPrompt(folder);
      });
      addSheetButton(body, '🗑️ 폴더 삭제 (내부 메모는 휴지통 보관)', '', true, () => {
        if (window.confirm('"' + folder.name + '" 폴더를 삭제하시겠습니까? (안의 메모는 안전하게 휴지통으로 이동합니다)')) {
          deleteFolderWithMemosToTrash(folder);
        }
      });
    });
  }

  function openSyncModal() {
    closeDrawer();
    document.getElementById('input-supabase-url').value = state.sync.url;
    document.getElementById('input-supabase-key').value = state.sync.key;
    document.getElementById('input-sync-secret').value = state.sync.secret;
    const statusBox = document.getElementById('sync-modal-status');
    if (state.sync.lastSyncedAt) {
      statusBox.textContent = '최근 동기화: ' + formatShortDate(state.sync.lastSyncedAt) +
        ' · 폴더 ' + state.folders.length + '개 / 메모 ' + state.memos.length + '개';
    }
    document.getElementById('sync-modal-backdrop').classList.remove('hidden');
  }

  function closeSyncModal() {
    document.getElementById('sync-modal-backdrop').classList.add('hidden');
  }

  // --- Mode & Quick Formatting Helpers ---
  function setMemoMode(mode) {
    state.activeRawMemoId = null;
    if (mode !== 'visual') state.slideFullscreen = false;
    const memo = state.memos.find((m) => m.id === state.selectedMemoId);
    if (memo) {
      state.tabByMemo[memo.id] = mode;
    }
    if (mode === 'raw' || mode === 'markdown') {
      state.displayMode = mode;
      persistUINow();
    }
    renderDetailPane(false);
    if (mode === 'raw') {
      setTimeout(() => {
        const ta = document.getElementById('memo-content-textarea');
        if (ta && !ta.disabled) ta.focus();
      }, 40);
    }
  }

  function applyQuickFormat(fmt) {
    const memo = state.memos.find((m) => m.id === state.selectedMemoId);
    const ta = document.getElementById('memo-content-textarea');
    if (!memo || memo.isTrashed || !ta) return;

    const start = ta.selectionStart || 0;
    const end = ta.selectionEnd || 0;
    const val = ta.value || '';
    const selected = val.slice(start, end);
    let insert = '';
    let cursorOffset = 0;

    if (fmt === 'bold') {
      insert = '**' + (selected || '굵은 텍스트') + '**';
      cursorOffset = selected ? insert.length : 2;
    } else if (fmt === 'code') {
      insert = '`' + (selected || '코드') + '`';
      cursorOffset = selected ? insert.length : 1;
    } else if (fmt === 'fence') {
      const prefix = (start > 0 && val[start - 1] !== '\n') ? '\n' : '';
      insert = prefix + '```text\n' + (selected || '여기에 대본이나 코드를 입력하세요') + '\n```\n';
      cursorOffset = prefix.length + 8;
    } else {
      const linePrefix = fmt === 'h2' ? '## ' : (fmt === 'task' ? '- [ ] ' : (fmt === 'bullet' ? '- ' : '> '));
      const needsNewline = (start > 0 && val[start - 1] !== '\n') ? '\n' : '';
      insert = needsNewline + linePrefix + selected;
      cursorOffset = insert.length;
    }

    ta.value = val.slice(0, start) + insert + val.slice(end);
    memo.content = ta.value;
    memo.updatedAt = new Date().toISOString();
    state.lastTypingAt = Date.now();
    schedulePersistAndSync([], [memo.id]);

    ta.focus();
    const pos = start + cursorOffset;
    ta.setSelectionRange(pos, pos);
    document.getElementById('memo-char-count').textContent = memo.content.length + '자';
    renderMemoList();
  }

  function copyTextToClipboard(text, onDone) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => { if (onDone) onDone(); }).catch(() => fallbackCopy(text, onDone));
    } else {
      fallbackCopy(text, onDone);
    }
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    if (onDone) onDone();
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
  }

  // --- Event Wiring ---
  function bindEvents() {
    document.getElementById('btn-open-drawer').addEventListener('click', openDrawer);
    document.getElementById('btn-close-drawer').addEventListener('click', closeDrawer);
    document.getElementById('drawer-backdrop').addEventListener('click', closeDrawer);

    document.getElementById('btn-new-root-folder').addEventListener('click', () => createFolderPrompt(null));
    const btnToggleFolderSel = document.getElementById('btn-toggle-folder-select');
    const btnMoveSelFolders = document.getElementById('btn-move-selected-folders');
    const btnCancelFolderSel = document.getElementById('btn-cancel-folder-select');
    if (btnToggleFolderSel) btnToggleFolderSel.addEventListener('click', toggleFolderSelectMode);
    if (btnMoveSelFolders) btnMoveSelFolders.addEventListener('click', openMoveSelectedFoldersAction);
    if (btnCancelFolderSel) btnCancelFolderSel.addEventListener('click', toggleFolderSelectMode);

    document.getElementById('fab-new-memo').addEventListener('click', createNewMemo);

    const btnThemeLight = document.getElementById('btn-theme-light');
    const btnThemeDark = document.getElementById('btn-theme-dark');
    const btnTopTheme = document.getElementById('btn-top-theme');
    if (btnThemeLight) btnThemeLight.addEventListener('click', () => setAppTheme('light'));
    if (btnThemeDark) btnThemeDark.addEventListener('click', () => setAppTheme('dark'));
    if (btnTopTheme) btnTopTheme.addEventListener('click', () => setAppTheme(state.theme === 'dark' ? 'light' : 'dark'));

    const btnForceShield = document.getElementById('btn-toggle-force-dark-shield');
    if (btnForceShield) btnForceShield.addEventListener('click', toggleForceDarkShield);
    const btnPortraitLock = document.getElementById('btn-toggle-portrait-lock');
    if (btnPortraitLock) btnPortraitLock.addEventListener('click', togglePortraitLock);

    const btnEnterMs = document.getElementById('btn-enter-multiselect');
    const btnSelectAllMs = document.getElementById('btn-select-all-memos');
    const btnExitMs = document.getElementById('btn-exit-multiselect');
    const btnMsMerge = document.getElementById('btn-ms-merge');
    const btnMsSummary = document.getElementById('btn-ms-summary');
    const btnMsMove = document.getElementById('btn-ms-move');
    const btnMsDelete = document.getElementById('btn-ms-delete');
    if (btnEnterMs) btnEnterMs.addEventListener('click', toggleMultiSelectMode);
    if (btnSelectAllMs) btnSelectAllMs.addEventListener('click', toggleSelectAllVisibleMemos);
    if (btnExitMs) btnExitMs.addEventListener('click', exitMultiSelectMode);
    if (btnMsMerge) btnMsMerge.addEventListener('click', openBulkMergeSheet);
    if (btnMsSummary) btnMsSummary.addEventListener('click', openBulkSummarySheet);
    if (btnMsMove) btnMsMove.addEventListener('click', openBulkMoveOrRestoreAction);
    if (btnMsDelete) btnMsDelete.addEventListener('click', bulkDeleteSelectedMemos);

    const btnCreateSlides = document.getElementById('btn-create-slides');
    if (btnCreateSlides) {
      btnCreateSlides.addEventListener('click', () => {
        const memo = state.memos.find((m) => m.id === state.selectedMemoId);
        if (memo) openCreateVisualMemoSheet(memo);
      });
    }

    const searchInput = document.getElementById('search-input');
    const clearSearchBtn = document.getElementById('btn-clear-search');
    const scopeBtn = document.getElementById('btn-search-scope');
    const scopePopover = document.getElementById('search-scope-popover');
    const prevHitBtn = document.getElementById('btn-search-prev');
    const nextHitBtn = document.getElementById('btn-search-next');
    const detailSearchToggle = document.getElementById('btn-detail-search-toggle');

    if (scopeBtn) {
      scopeBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        state.searchScopePopoverOpen = !state.searchScopePopoverOpen;
        syncUnifiedSearchUI();
      });
    }
    if (scopePopover) {
      scopePopover.querySelectorAll('.scope-option-card').forEach((cardBtn) => {
        cardBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          setSearchScope(cardBtn.getAttribute('data-scope'));
        });
      });
    }
    document.addEventListener('click', (e) => {
      if (!state.searchScopePopoverOpen) return;
      const shell = document.getElementById('unified-search-shell');
      if (shell && !shell.contains(e.target)) {
        state.searchScopePopoverOpen = false;
        syncUnifiedSearchUI();
      }
    });

    if (detailSearchToggle) {
      detailSearchToggle.addEventListener('click', () => {
        if (state.detailSearchDocked) {
          state.detailSearchDocked = false;
          syncUnifiedSearchUI();
        } else {
          state.detailSearchDocked = true;
          state.searchScope = 'selected';
          state.shouldScrollToHit = Boolean((state.searchQuery || '').trim());
          renderDetailPane(true);
          setTimeout(() => { if (searchInput) searchInput.focus(); }, 40);
        }
      });
    }

    if (prevHitBtn) prevHitBtn.addEventListener('click', () => stepActiveSearchMatch(-1));
    if (nextHitBtn) nextHitBtn.addEventListener('click', () => stepActiveSearchMatch(1));

    searchInput.addEventListener('input', () => {
      state.searchQuery = searchInput.value;
      state.activeSearchHitIndex = 0;
      state.shouldScrollToHit = (state.searchScope === 'selected');
      if (state.searchScope === 'all' && isMobileLayout() && state.mobileView === 'detail' && (state.searchQuery || '').trim()) {
        state.mobileView = 'list';
        state.detailSearchDocked = false;
      }
      renderMemoList();
      renderDetailPane(true);
      syncUnifiedSearchUI();
    });
    searchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        stepActiveSearchMatch(e.shiftKey ? -1 : 1);
      } else if (e.key === 'Escape') {
        if (state.searchScopePopoverOpen) {
          state.searchScopePopoverOpen = false;
          syncUnifiedSearchUI();
        } else if (state.searchQuery) {
          searchInput.value = '';
          state.searchQuery = '';
          state.activeSearchHitIndex = 0;
          renderMemoList();
          renderDetailPane(true);
          syncUnifiedSearchUI();
        }
      }
    });
    clearSearchBtn.addEventListener('click', () => {
      if (state.searchQuery) {
        searchInput.value = '';
        state.searchQuery = '';
        state.activeSearchHitIndex = 0;
        renderMemoList();
        renderDetailPane(true);
        syncUnifiedSearchUI();
        searchInput.focus();
      } else if (state.detailSearchDocked) {
        state.detailSearchDocked = false;
        syncUnifiedSearchUI();
      }
    });

    // iPad / Desktop keyboard shortcut Cmd+F / Ctrl+F focuses unified search bar
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        if (isMobileLayout() && state.mobileView === 'detail' && state.selectedMemoId) {
          state.detailSearchDocked = true;
          state.searchScope = 'selected';
        }
        syncUnifiedSearchUI();
        searchInput.focus();
        searchInput.select();
      }
    });

    document.getElementById('btn-cycle-sort').addEventListener('click', () => {
      state.sortIndex = (state.sortIndex + 1) % SORT_MODES.length;
      persistUINow();
      renderMemoList();
    });

    // Detail header & navigation
    document.getElementById('btn-back-to-list').addEventListener('click', () => {
      state.mobileView = 'list';
      state.detailSearchDocked = false;
      state.activeRawMemoId = null;
      state.slideFullscreen = false;
      renderAll(false);
    });

    document.getElementById('btn-mode-visual').addEventListener('click', () => setMemoMode('visual'));
    document.getElementById('btn-mode-markdown').addEventListener('click', () => setMemoMode('markdown'));
    document.getElementById('btn-mode-raw').addEventListener('click', () => setMemoMode('raw'));
    document.getElementById('btn-footer-toggle-mode').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      const vKind = getVisualKind(memo);
      const curTab = getEffectiveTabFor(memo);
      if (curTab === 'visual') setMemoMode('markdown');
      else if (vKind) setMemoMode('visual');
      else setMemoMode(curTab === 'markdown' ? 'raw' : 'markdown');
    });

    const zoomBackdrop = document.getElementById('capture-zoom-backdrop');
    const closeZoomBtn = document.getElementById('btn-close-capture-zoom');
    if (closeZoomBtn) closeZoomBtn.addEventListener('click', closeCaptureZoomModal);
    if (zoomBackdrop) {
      zoomBackdrop.addEventListener('click', (e) => {
        if (e.target === zoomBackdrop) closeCaptureZoomModal();
      });
    }

    document.addEventListener('keydown', (e) => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (!memo || getEffectiveTabFor(memo) !== 'visual' || getVisualKind(memo) !== 'slideDeck') return;
      if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
      const doc = ensureSlideDeckDocument(memo);
      const total = (doc.slides || []).length;
      if (!total) return;
      const cur = typeof state.slideIndexByMemo[memo.id] === 'number' ? state.slideIndexByMemo[memo.id] : 0;
      if (e.key === 'ArrowRight' && cur < total - 1) {
        state.slideIndexByMemo[memo.id] = cur + 1;
        renderDetailPane(true);
      } else if (e.key === 'ArrowLeft' && cur > 0) {
        state.slideIndexByMemo[memo.id] = cur - 1;
        renderDetailPane(true);
      } else if (e.key === 'Escape' && state.slideFullscreen) {
        state.slideFullscreen = false;
        renderDetailPane(true);
      }
    });

    // Double-tap on rendered markdown switches right into edit mode
    let lastMdTap = 0;
    document.getElementById('markdown-render-view').addEventListener('click', (e) => {
      if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'BUTTON')) return;
      const now = Date.now();
      if (now - lastMdTap < 320) {
        setMemoMode('raw');
      }
      lastMdTap = now;
    });

    document.getElementById('btn-toggle-star').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (!memo) return;
      memo.isStarred = !memo.isStarred;
      memo.updatedAt = new Date().toISOString();
      schedulePersistAndSync([], [memo.id]);
      renderDetailPane(true);
      renderMemoList();
    });

    document.getElementById('btn-move-folder').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      openFolderPickerSheet(memo);
    });

    document.getElementById('btn-open-memo-menu').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      openMemoOptionsSheet(memo);
    });

    document.getElementById('btn-restore-memo').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (!memo) return;
      memo.isTrashed = false;
      memo.updatedAt = new Date().toISOString();
      schedulePersistAndSync([], [memo.id]);
      renderAll(false);
    });

    document.getElementById('btn-perm-delete-memo').addEventListener('click', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (memo && window.confirm('영구 삭제하시겠습니까?')) {
        permanentDeleteMemo(memo.id);
      }
    });

    // Live title & textarea editing
    const titleInput = document.getElementById('memo-title-input');
    titleInput.addEventListener('input', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (!memo || memo.isTrashed) return;
      memo.title = titleInput.value;
      memo.updatedAt = new Date().toISOString();
      state.lastTypingAt = Date.now();
      schedulePersistAndSync([], [memo.id]);
      renderMemoList();
    });

    const textarea = document.getElementById('memo-content-textarea');
    textarea.addEventListener('input', () => {
      const memo = state.memos.find((m) => m.id === state.selectedMemoId);
      if (!memo || memo.isTrashed) return;
      memo.content = textarea.value;
      memo.updatedAt = new Date().toISOString();
      state.lastTypingAt = Date.now();
      document.getElementById('memo-char-count').textContent = memo.content.length + '자';
      schedulePersistAndSync([], [memo.id]);
      renderMemoList();
    });

    document.querySelectorAll('.quick-format-bar button').forEach((btn) => {
      btn.addEventListener('click', () => applyQuickFormat(btn.getAttribute('data-fmt')));
    });

    // Bottom sheet & Sync modal events
    document.getElementById('btn-close-sheet').addEventListener('click', closeSheet);
    document.getElementById('sheet-backdrop').addEventListener('click', (e) => {
      if (e.target.id === 'sheet-backdrop') closeSheet();
    });

    document.getElementById('btn-sync-now').addEventListener('click', () => {
      if (isSyncConfigured()) {
        syncWithSupabase(false);
        openSyncModal();
      } else {
        openSyncModal();
      }
    });
    document.getElementById('btn-open-sync-modal-drawer').addEventListener('click', openSyncModal);
    document.getElementById('btn-close-sync-modal').addEventListener('click', closeSyncModal);
    document.getElementById('sync-modal-backdrop').addEventListener('click', (e) => {
      if (e.target.id === 'sync-modal-backdrop') closeSyncModal();
    });

    document.getElementById('btn-toggle-key-vis').addEventListener('click', () => {
      const keyInput = document.getElementById('input-supabase-key');
      keyInput.type = keyInput.type === 'password' ? 'text' : 'password';
    });

    document.getElementById('btn-save-sync').addEventListener('click', () => {
      const rawUrl = document.getElementById('input-supabase-url').value;
      const rawKey = document.getElementById('input-supabase-key').value.trim();
      const rawSecret = document.getElementById('input-sync-secret').value.trim();

      if (!rawUrl.trim() || !rawKey || !rawSecret) {
        document.getElementById('sync-modal-status').textContent = '⚠️ Project URL, API Key, 동기화 보안 키 3가지를 모두 입력해 주세요.';
        return;
      }

      const norm = normalizeBaseURL(rawUrl);
      const changed = (state.sync.url !== norm || state.sync.secret !== rawSecret);
      state.sync.url = norm;
      state.sync.key = rawKey;
      state.sync.secret = rawSecret;
      if (changed) {
        state.sync.lastCursor = null;
        state.sync.pullCounter = 0;
        if (realtimeSocket) {
          try { realtimeSocket.close(); } catch (_) {}
          realtimeSocket = null;
        }
        state.folders.forEach((f) => { state.sync.dirtyFolders[f.id.toLowerCase()] = f.updatedAt; });
        state.memos.forEach((m) => { state.sync.dirtyMemos[m.id.toLowerCase()] = m.updatedAt; });
      }
      persistSyncNow();
      closeSyncModal();
      syncWithSupabase(true);
    });

    document.getElementById('btn-disconnect-sync').addEventListener('click', () => {
      if (!window.confirm('클라우드 동기화 연결을 해제하시겠습니까? (현재 기기에 저장된 메모는 그대로 유지됩니다)')) return;
      state.sync.url = '';
      state.sync.key = '';
      state.sync.secret = '';
      state.sync.lastCursor = null;
      if (realtimeSocket) {
        try { realtimeSocket.close(); } catch (_) {}
        realtimeSocket = null;
      }
      persistSyncNow();
      updateSyncIndicators('unconfigured', '연결 필요');
      closeSyncModal();
      showToast('클라우드 연결이 해제되었습니다.');
    });

    // Orientation & Resize Guards (Hardware-proof Portrait Lock on Galaxy)
    const onOrientOrResize = () => {
      applyOrientationLock();
      renderDetailPane(true);
    };
    window.addEventListener('resize', onOrientOrResize);
    window.addEventListener('orientationchange', () => setTimeout(onOrientOrResize, 40));
    if (window.screen && window.screen.orientation && window.screen.orientation.addEventListener) {
      window.screen.orientation.addEventListener('change', onOrientOrResize);
    }
    document.addEventListener('touchstart', () => {
      if (state.portraitLock && isPhoneDevice() && window.screen && window.screen.orientation && window.screen.orientation.lock) {
        window.screen.orientation.lock('portrait').catch(() => {});
      }
    }, { once: true, passive: true });

    window.addEventListener('online', () => { if (isSyncConfigured()) syncWithSupabase(false); });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') {
        applyOrientationLock();
        if (isSyncConfigured()) syncWithSupabase(false);
      }
    });

    // PWA Install prompt (Galaxy Chrome / Samsung Internet)
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      state.deferredInstallPrompt = e;
      document.getElementById('pwa-install-card').classList.remove('hidden');
    });

    document.getElementById('btn-install-pwa').addEventListener('click', async () => {
      if (!state.deferredInstallPrompt) return;
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice;
      state.deferredInstallPrompt = null;
      document.getElementById('pwa-install-card').classList.add('hidden');
    });
  }

  // --- Boot ---
  function init() {
    loadStateFromStorage();
    probeBrowserForcedDark();
    const onboardedFromQR = checkHashOnboarding();
    bindEvents();
    applyOrientationLock();

    if (!state.selectedMemoId && !isMobileLayout()) {
      const first = getFilteredMemos()[0];
      if (first) state.selectedMemoId = first.id;
    }

    renderAll(false);

    if ('serviceWorker' in navigator && window.location.protocol.startsWith('http')) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }

    if (isSyncConfigured()) {
      syncWithSupabase(onboardedFromQR || !state.sync.lastCursor);
    } else {
      updateSyncIndicators('unconfigured', '연결 필요');
    }

    clearInterval(pollIntervalId);
    pollIntervalId = setInterval(() => {
      if (document.visibilityState === 'visible' && isSyncConfigured()) {
        syncWithSupabase(false);
      }
    }, 4500);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
