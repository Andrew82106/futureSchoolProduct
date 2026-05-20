import {
  dashboardStats,
  sampleDataset,
  riskIncidents,
  hardeningSuggestions,
  reportsList
} from './data/mockData.js';

// 全局应用状态 (Global Application State)
const state = {
  currentTab: 'dashboard',
  selectedSample: 'sample_001.exe',
  selectedModel: 'HMFNet',
  currentIncidentFilter: { risk: 'all', status: 'all' },
  activeHardeningModel: 'HMFNet',
  runningEvaluation: false,
  evaluationTimer: null,
  uploadedFile: null,
  mockDatabase: {
    dashboardStats,
    sampleDataset,
    riskIncidents,
    reportsList
  }
};

// 页面载入初始化
document.addEventListener('DOMContentLoaded', () => {
  initRouter();
  initDashboard();
  initDetection();
  initAnalysis();
  initEvaluation();
  initIncidents();
  initHardening();
  initReports();
  initSettings();
  
  // 首次渲染仪表盘数据
  renderDashboard();
});

/* ==========================================================================
   1. 路由控制与切换逻辑 (Router & Tab Navigation)
   ========================================================================== */
function initRouter() {
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => {
    item.addEventListener('click', (e) => {
      const tabName = item.getAttribute('data-tab');
      appRouter(tabName);
    });
  });

  // 全局暴露路由方法，方便HTML调用
  window.appRouter = appRouter;
}

function appRouter(tabName) {
  state.currentTab = tabName;

  // 更新侧边栏激活状态
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => {
    if (item.getAttribute('data-tab') === tabName) {
      item.classList.add('active');
    } else {
      item.classList.remove('active');
    }
  });

  // 更新选项卡面板显示
  const panels = document.querySelectorAll('.tab-panel');
  panels.forEach(panel => {
    if (panel.id === `tab-${tabName}`) {
      panel.classList.add('active');
    } else {
      panel.classList.remove('active');
    }
  });

  // 更新页眉标题
  const titleEl = document.getElementById('current-view-title');
  const subtitleEl = document.getElementById('current-view-subtitle');

  const routeMeta = {
    dashboard: { title: '安全态势总览', subtitle: '实时监控多模态检测状态与鲁棒性评分' },
    detection: { title: '样本检测中心', subtitle: '上传 PE 样本，获取多引擎多模态检测结果' },
    analysis: { title: '多模态可解释性分析', subtitle: '可视化展示静态字节灰度图像与动态 API 行为拓扑图' },
    evaluation: { title: '模型鲁棒性评估中心', subtitle: '通过跨模态对抗扰动压力测试评估模型的检测防线' },
    incidents: { title: '逃逸风险事件管理', subtitle: '审核与处置由于模型脆弱度引发的逃逸警告记录' },
    hardening: { title: '模型加固防范建议', subtitle: '结合系统测试弱点提供重训练与防御架构方案' },
    reports: { title: '安全评估报告中心', subtitle: '导出、打印和查看样本分析与模型强度报告' },
    settings: { title: '系统配置管理', subtitle: '微调评估引擎决策参数与 DQN 网络超参数' }
  };

  if (routeMeta[tabName]) {
    titleEl.textContent = routeMeta[tabName].title;
    subtitleEl.textContent = routeMeta[tabName].subtitle;
  }

  // 触发特定页面的二次渲染逻辑
  if (tabName === 'dashboard') {
    renderDashboard();
  } else if (tabName === 'analysis') {
    renderAnalysisPage();
  } else if (tabName === 'evaluation') {
    populateEvaluationSelectors();
  } else if (tabName === 'incidents') {
    renderIncidentsTable();
  } else if (tabName === 'hardening') {
    renderHardeningPage();
  } else if (tabName === 'reports') {
    renderReportsTable();
  }
}

/* ==========================================================================
   2. 安全态势模块逻辑 (Dashboard Component)
   ========================================================================== */
function initDashboard() {
  // 无特殊初始化，均由渲染驱动
}

function renderDashboard() {
  const stats = state.mockDatabase.dashboardStats;

  // 1. 填充卡片指标
  animateCounter('stat-checked', stats.todayChecked);
  animateCounter('stat-malicious', stats.maliciousCount);
  animateCounter('stat-highrisk', stats.highRiskCount);
  document.getElementById('stat-robustness').textContent = `${stats.modelRobustnessScore}%`;

  document.getElementById('system-risk-level').textContent = stats.riskLevel;
  document.getElementById('system-risk-reason').textContent = stats.riskReason;

  // 2. 渲染模型状态列表
  const listEl = document.getElementById('engine-status-list');
  listEl.innerHTML = '';
  stats.models.forEach(model => {
    const card = document.createElement('div');
    card.className = 'model-status-card';
    card.innerHTML = `
      <div class="model-card-top">
        <h4>${model.name}</h4>
        <span class="badge ${model.robustness >= 80 ? 'badge-green' : 'badge-orange'}">
          鲁棒性评分 ${model.robustness}
        </span>
      </div>
      <div class="model-card-meta">
        <span>分类准确率: ${model.acc}%</span>
        <span class="text-green">${model.status}</span>
      </div>
      <p class="model-card-desc">${model.desc}</p>
    `;
    listEl.innerHTML += card.outerHTML;
  });

  // 3. 渲染高风险样本列表
  const tbody = document.getElementById('dashboard-incident-table');
  tbody.innerHTML = '';
  stats.recentBypassList.forEach(item => {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td><strong style="color: #fff;">${item.name}</strong></td>
      <td><span class="badge badge-red">${item.family}</span></td>
      <td class="code-font">${item.confidence}</td>
      <td><span class="badge ${item.risk === '高' ? 'badge-red' : 'badge-orange'}">${item.risk}风险</span></td>
      <td>${item.time}</td>
      <td><span class="dot ${item.status === '待处置' ? 'dot-orange' : 'dot-green'}"></span> ${item.status}</td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="appRouter('evaluation'); document.getElementById('eval-select-sample').value='${item.id}';">开启压力评估</button>
      </td>
    `;
    tbody.appendChild(row);
  });

  // 4. 绘制趋势图表 (SVG Line Chart)
  drawTrendChart(stats.trendData);

  // 5. 绘制饼图 (SVG Pie Chart)
  drawPieChart(stats.families);
}

// 模拟数值渐变动画
function animateCounter(id, targetVal) {
  const el = document.getElementById(id);
  if (!el) return;
  let start = 0;
  const duration = 800;
  const startTime = performance.now();

  function update(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    // 缓动函数
    const easeOutQuad = progress * (2 - progress);
    const currentVal = Math.floor(easeOutQuad * targetVal);
    el.textContent = currentVal.toLocaleString();

    if (progress < 1) {
      requestAnimationFrame(update);
    } else {
      el.textContent = targetVal.toLocaleString();
    }
  }
  requestAnimationFrame(update);
}

function drawTrendChart(data) {
  const container = document.getElementById('trend-chart-box');
  if (!container) return;
  const width = container.clientWidth || 500;
  const height = 180;

  const maxVal = Math.max(...data.map(d => d.checked)) * 1.15;
  const minVal = 0;

  // 转化为坐标点
  const checkedPoints = data.map((d, i) => {
    const x = (i / (data.length - 1)) * (width - 60) + 40;
    const y = height - 30 - ((d.checked - minVal) / (maxVal - minVal)) * (height - 50);
    return { x, y };
  });

  const maliciousPoints = data.map((d, i) => {
    const x = (i / (data.length - 1)) * (width - 60) + 40;
    const y = height - 30 - ((d.malicious - minVal) / (maxVal - minVal)) * (height - 50);
    return { x, y };
  });

  const bypassPoints = data.map((d, i) => {
    const x = (i / (data.length - 1)) * (width - 60) + 40;
    const y = height - 30 - ((d.bypass * 20 - minVal) / (maxVal - minVal)) * (height - 50); // 放大20倍展示
    return { x, y };
  });

  // 创建 SVG 内容
  let svgContent = `<svg width="${width}" height="${height}">`;

  // 绘制网格背景线与标签
  for (let v = 0; v <= 4; v++) {
    const y = height - 30 - (v / 4) * (height - 50);
    const labelVal = Math.floor(minVal + (v / 4) * (maxVal - minVal));
    svgContent += `
      <line x1="40" y1="${y}" x2="${width - 20}" y2="${y}" stroke="rgba(255,255,255,0.05)" stroke-width="1"/>
      <text x="5" y="${y + 4}" fill="#64748B" font-size="9" font-family="monospace">${labelVal}</text>
    `;
  }

  // X轴标签
  data.forEach((d, i) => {
    const x = (i / (data.length - 1)) * (width - 60) + 40;
    svgContent += `<text x="${x - 12}" y="${height - 8}" fill="#64748B" font-size="9">${d.date}</text>`;
  });

  // 生成折线折角折叠算法
  const makePath = points => points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');

  svgContent += `
    <!-- 渐变蒙版 -->
    <defs>
      <linearGradient id="blue-grad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#00F2FE" stop-opacity="0.15"/>
        <stop offset="100%" stop-color="#00F2FE" stop-opacity="0"/>
      </linearGradient>
    </defs>
    
    <!-- 填充层 -->
    <path d="${makePath(checkedPoints)} L ${checkedPoints[checkedPoints.length - 1].x} ${height - 30} L ${checkedPoints[0].x} ${height - 30} Z" fill="url(#blue-grad)"/>

    <!-- 绘制各条折线 -->
    <path d="${makePath(checkedPoints)}" fill="none" stroke="#00F2FE" stroke-width="2" stroke-linecap="round"/>
    <path d="${makePath(maliciousPoints)}" fill="none" stroke="#FF4B5C" stroke-width="2" stroke-linecap="round"/>
    <path d="${makePath(bypassPoints)}" fill="none" stroke="#FF9F43" stroke-width="2" stroke-dasharray="3,3" stroke-linecap="round"/>
  `;

  // 绘制数据圆点
  checkedPoints.forEach(p => {
    svgContent += `<circle cx="${p.x}" cy="${p.y}" r="3" fill="#00F2FE" stroke="#060814" stroke-width="1"/>`;
  });
  maliciousPoints.forEach(p => {
    svgContent += `<circle cx="${p.x}" cy="${p.y}" r="3" fill="#FF4B5C" stroke="#060814" stroke-width="1"/>`;
  });

  svgContent += `</svg>`;
  container.innerHTML = svgContent;
}

function drawPieChart(families) {
  const container = document.getElementById('pie-chart-box');
  const legendBox = document.getElementById('family-legend-box');
  if (!container || !legendBox) return;

  const total = families.reduce((acc, curr) => acc + curr.count, 0);

  // 用 SVG circle conic-gradient 绘制饼图或动态生成 path 扇区
  let accumulatedAngle = 0;
  let svgContent = `<svg width="180" height="180" viewBox="0 0 100 100">`;

  families.forEach((fam) => {
    const percentage = (fam.count / total) * 100;
    const angle = (fam.count / total) * 360;

    // 计算极坐标弧度坐标点 (半径40，中心50, 50)
    const r = 38;
    const x1 = 50 + r * Math.cos((accumulatedAngle - 90) * Math.PI / 180);
    const y1 = 50 + r * Math.sin((accumulatedAngle - 90) * Math.PI / 180);

    accumulatedAngle += angle;

    const x2 = 50 + r * Math.cos((accumulatedAngle - 90) * Math.PI / 180);
    const y2 = 50 + r * Math.sin((accumulatedAngle - 90) * Math.PI / 180);

    const largeArcFlag = angle > 180 ? 1 : 0;

    svgContent += `
      <path d="M 50 50 L ${x1} ${y1} A ${r} ${r} 0 ${largeArcFlag} 1 ${x2} ${y2} Z" 
            fill="${fam.color}" 
            stroke="#0c0f24" 
            stroke-width="1"
            style="transition: transform 0.2s; cursor: pointer;"
            onmouseover="this.style.transform='scale(1.04)'; this.style.transformOrigin='50px 50px';"
            onmouseout="this.style.transform='scale(1)';"
      />
    `;
  });

  // 中间挖空，形成甜甜圈样式 (环形图)
  svgContent += `<circle cx="50" cy="50" r="22" fill="#0d1126" />`;
  svgContent += `</svg>`;
  container.innerHTML = svgContent;

  // 渲染图例
  legendBox.innerHTML = '';
  families.forEach(fam => {
    const legendItem = document.createElement('div');
    legendItem.className = 'family-legend-item';
    legendItem.innerHTML = `
      <span class="family-legend-name">
        <span class="legend-dot" style="background-color: ${fam.color}"></span>
        <span>${fam.name}</span>
      </span>
      <span class="family-legend-val">${fam.count} 份 (${fam.percentage}%)</span>
    `;
    legendBox.appendChild(legendItem);
  });
}

/* ==========================================================================
   3. 样本检测中心逻辑 (Detection Component)
   ========================================================================== */
function initDetection() {
  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('file-input');
  const btnUpload = document.getElementById('btn-upload-file');
  const btnSelectMock = document.getElementById('btn-select-mock');

  btnUpload.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', handleFileSelect);

  // 拖拽上传支持
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--color-purple)';
    dropZone.style.background = 'rgba(158, 87, 255, 0.03)';
  });

  dropZone.addEventListener('dragleave', () => {
    dropZone.style.borderColor = 'var(--color-cyan)';
    dropZone.style.background = 'transparent';
  });

  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.style.borderColor = 'var(--color-cyan)';
    dropZone.style.background = 'transparent';
    if (e.dataTransfer.files.length > 0) {
      triggerDetectionPipeline(e.dataTransfer.files[0].name);
    }
  });

  btnSelectMock.addEventListener('click', () => {
    // 弹出内置样本选择列表
    const keys = Object.keys(sampleDataset);
    const mockName = keys[Math.floor(Math.random() * keys.length)];
    triggerDetectionPipeline(mockName);
  });

  // 跳转证据分析与评估
  document.getElementById('btn-go-analyze').addEventListener('click', () => {
    appRouter('analysis');
  });

  document.getElementById('btn-go-evaluate').addEventListener('click', () => {
    appRouter('evaluation');
  });
}

function handleFileSelect(e) {
  if (e.target.files.length > 0) {
    triggerDetectionPipeline(e.target.files[0].name);
  }
}

// 模拟检测流程 (Simulation Pipeline)
function triggerDetectionPipeline(filename) {
  const dropZone = document.getElementById('drop-zone');
  const progressCard = document.getElementById('upload-progress-card');
  const peCard = document.getElementById('pe-info-card');
  const resultCard = document.getElementById('detection-result-card');
  const enginesCard = document.getElementById('detection-engines-card');
  const placeholder = document.getElementById('detection-placeholder');

  // 初始化视窗显示
  dropZone.classList.add('hidden');
  progressCard.classList.remove('hidden');
  peCard.classList.add('hidden');
  resultCard.classList.add('hidden');
  enginesCard.classList.add('hidden');
  placeholder.classList.add('hidden');

  // 获取对应的 Mock 数据
  let sampleData = sampleDataset[filename];
  if (!sampleData) {
    // 如果是外部随意上传的文件名，默认分配 sample_001.exe 的高危结构
    sampleData = sampleDataset['sample_001.exe'];
    sampleData.name = filename;
  }

  // 写入当前激活分析的样本
  state.selectedSample = filename;
  // 确保数据层名称也是一致的
  sampleDataset[filename] = sampleData;

  const progressFill = document.getElementById('progress-fill');
  const progressPercent = document.getElementById('progress-percent');
  const progressFilename = document.getElementById('progress-filename');
  const progressMsg = document.getElementById('progress-status-msg');

  progressFilename.textContent = filename;

  let currentProgress = 0;
  const stages = [
    { percent: 15, msg: '正在校验 PE32 格式文件完整性...' },
    { percent: 35, msg: '正在提取 COFF 头及二进制灰度图像纹理结构...' },
    { percent: 65, msg: '正在运行沙箱，抓取 API 调用跟踪链路图...' },
    { percent: 85, msg: '多模态决策层合并提取，引擎投票机制判决中...' },
    { percent: 100, msg: '安全检测判决完成。' }
  ];

  const interval = setInterval(() => {
    currentProgress += 2;
    progressFill.style.width = `${currentProgress}%`;
    progressPercent.textContent = `${currentProgress}%`;

    const activeStage = stages.find(s => currentProgress <= s.percent);
    if (activeStage) {
      progressMsg.textContent = activeStage.msg;
    }

    if (currentProgress >= 100) {
      clearInterval(interval);
      setTimeout(() => {
        // 完成，展示结果
        progressCard.classList.add('hidden');
        renderDetectionResult(sampleData);
      }, 300);
    }
  }, 40);
}

function renderDetectionResult(sample) {
  document.getElementById('pe-info-card').classList.remove('hidden');
  document.getElementById('detection-result-card').classList.remove('hidden');
  document.getElementById('detection-engines-card').classList.remove('hidden');

  // 1. 填充基础静态特征
  document.getElementById('pe-name').textContent = sample.name;
  document.getElementById('pe-type').textContent = sample.fileType;
  document.getElementById('pe-size').textContent = sample.fileSize;
  document.getElementById('pe-imports').textContent = `${sample.importsCount} 个 API`;
  document.getElementById('pe-md5').textContent = sample.md5;
  document.getElementById('pe-sha256').textContent = sample.sha256;

  // 2. 填充段区表格
  const sectbody = document.getElementById('pe-sections-table');
  sectbody.innerHTML = '';
  sample.sections.forEach(s => {
    sectbody.innerHTML += `
      <tr>
        <td><strong class="code-font" style="color: #fff;">${s.name}</strong></td>
        <td>${s.size}</td>
        <td class="code-font">${s.entropy}</td>
        <td><span class="${s.isExecutable.includes('是') ? 'text-cyan' : 'text-gray'}">${s.isExecutable}</span></td>
      </tr>
    `;
  });

  // 3. 填充判决结果
  const verdict = sample.detection;
  const isMalicious = verdict.result === '恶意软件';

  const badgeRisk = document.getElementById('detection-badge-risk');
  const mainVerdict = document.getElementById('detection-main-verdict');
  const verdictFamily = document.getElementById('detection-verdict-family');
  const confidenceVal = document.getElementById('detection-confidence-val');
  const confidenceFill = document.getElementById('detection-confidence-fill');

  mainVerdict.textContent = verdict.result;
  verdictFamily.textContent = verdict.family;
  confidenceVal.textContent = `${verdict.confidence}%`;
  confidenceFill.style.width = `${verdict.confidence}%`;

  // 颜色样式修正
  if (isMalicious) {
    mainVerdict.className = 'result-status text-red';
    badgeRisk.className = 'badge badge-red';
    badgeRisk.textContent = verdict.riskLevel;
    confidenceFill.className = 'meter-fill';
    confidenceFill.style.backgroundColor = 'var(--color-red)';
    confidenceFill.style.boxShadow = '0 0 8px var(--color-red)';
    // 允许评估
    document.getElementById('btn-go-evaluate').removeAttribute('disabled');
  } else {
    mainVerdict.className = 'result-status text-green';
    badgeRisk.className = 'badge badge-green';
    badgeRisk.textContent = verdict.riskLevel;
    confidenceFill.style.backgroundColor = 'var(--color-green)';
    confidenceFill.style.boxShadow = '0 0 8px var(--color-green)';
    // 良性程序禁用评估
    document.getElementById('btn-go-evaluate').setAttribute('disabled', 'true');
  }

  // 4. 填充引擎投票
  const votesList = document.getElementById('detection-engine-votes');
  votesList.innerHTML = '';
  verdict.voting.forEach(v => {
    const isEngineMal = v.result !== 'Benign' && v.result !== 'Benign (白名单/安全)';
    votesList.innerHTML += `
      <div class="engine-vote-row">
        <div class="engine-vote-info">
          <h5>${v.name}</h5>
          <span>检测判定: <strong class="${isEngineMal ? 'text-red' : 'text-green'}">${v.result}</strong></span>
        </div>
        <div class="engine-vote-badge-box">
          <span class="code-font text-gray">${v.confidence}%</span>
          <span class="badge ${isEngineMal ? 'badge-red' : 'badge-green'}">
            ${isEngineMal ? '恶意' : '安全'}
          </span>
        </div>
      </div>
    `;
  });
}

/* ==========================================================================
   4. 多模态分析中心逻辑 (Analysis Component)
   ========================================================================== */
function initAnalysis() {
  document.getElementById('btn-change-analysis-sample').addEventListener('click', () => {
    appRouter('detection');
  });

  document.getElementById('toggle-gradcam').addEventListener('change', () => {
    drawGrayImage();
  });
}

function renderAnalysisPage() {
  const activeName = state.selectedSample;
  const sample = sampleDataset[activeName] || sampleDataset['sample_001.exe'];

  document.getElementById('analysis-active-name').textContent = sample.name;

  // 1. 绘制静态灰度图
  drawGrayImage();

  // 2. 渲染静态脆弱点列表
  const hotspotList = document.getElementById('static-hotspot-list');
  hotspotList.innerHTML = '';
  if (sample.analysis.hotspots.length > 0) {
    sample.analysis.hotspots.forEach(h => {
      hotspotList.innerHTML += `
        <li class="hotspot-item">
          <span>${h.label}</span>
          <span class="badge badge-purple">影响权重 ${h.weight}</span>
        </li>
      `;
    });
  } else {
    hotspotList.innerHTML = '<div class="text-xs text-gray">无易损热力图区域 (良性样本)</div>';
  }

  // 3. 绘制 API 调用图 (SVG)
  drawApiCallGraph(sample.analysis.graph);

  // 4. 更新贡献度滑块/展示
  const staticVal = sample.analysis.staticContribution;
  const dynamicVal = sample.analysis.dynamicContribution;

  document.getElementById('contribution-static-val').textContent = `${staticVal}%`;
  document.getElementById('contribution-static-bar').style.width = `${staticVal}%`;
  document.getElementById('contribution-dynamic-val').textContent = `${dynamicVal}%`;
  document.getElementById('contribution-dynamic-bar').style.width = `${dynamicVal}%`;

  // 复位节点探针
  resetNodeInspector();
}

function drawGrayImage() {
  const canvas = document.getElementById('gray-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const activeName = state.selectedSample;
  const sample = sampleDataset[activeName] || sampleDataset['sample_001.exe'];

  // 生成伪随机伪二进制灰度像素数据
  const imgSize = 256;
  const imgData = ctx.createImageData(imgSize, imgSize);
  
  // 采用固定种子使得特定样本图像相同
  let seed = 0;
  for (let i = 0; i < sample.name.length; i++) {
    seed += sample.name.charCodeAt(i);
  }

  function randomPseudo() {
    const x = Math.sin(seed++) * 10000;
    return x - Math.floor(x);
  }

  for (let y = 0; y < imgSize; y++) {
    for (let x = 0; x < imgSize; x++) {
      const idx = (y * imgSize + x) * 4;
      // 模拟PE不同节区的纹理分布
      let val = 0;
      if (y < 80) {
        // 代码节纹理，呈条纹状
        val = Math.floor(randomPseudo() * 120) + (x % 32 < 12 ? 80 : 20);
      } else if (y < 160) {
        // 数据节纹理，高熵度随机
        val = Math.floor(randomPseudo() * 255);
      } else {
        // 资源节纹理，大片空白或低值
        val = randomPseudo() > 0.85 ? Math.floor(randomPseudo() * 200) : 10;
      }

      imgData.data[idx] = val;     // R
      imgData.data[idx + 1] = val; // G
      imgData.data[idx + 2] = val; // B
      imgData.data[idx + 3] = 255; // A
    }
  }

  ctx.putImageData(imgData, 0, 0);

  // 判断是否需要叠加热力图 overlay (Grad-CAM)
  const showGradcam = document.getElementById('toggle-gradcam').checked;
  if (showGradcam && sample.analysis.hotspots.length > 0) {
    sample.analysis.hotspots.forEach(h => {
      // 绘制热力发光径向渐变
      const grad = ctx.createRadialGradient(h.x, h.y, 2, h.x, h.y, h.radius);
      grad.addColorStop(0, 'rgba(255, 75, 92, 0.8)');
      grad.addColorStop(0.3, 'rgba(255, 75, 92, 0.4)');
      grad.addColorStop(1, 'rgba(255, 75, 92, 0)');

      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(h.x, h.y, h.radius, 0, Math.PI * 2);
      ctx.fill();
    });
  }
}

function drawApiCallGraph(graph) {
  const svg = document.getElementById('api-svg');
  if (!svg) return;
  svg.innerHTML = ''; // 清空

  const width = 500;
  const height = 350;

  // 定义连线色彩发光滤镜
  svg.innerHTML += `
    <defs>
      <linearGradient id="link-grad" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="var(--color-cyan)" stop-opacity="0.3"/>
        <stop offset="100%" stop-color="var(--color-purple)" stop-opacity="0.3"/>
      </linearGradient>
    </defs>
  `;

  // 映射节点物理坐标 (环形和力导向假象排布)
  const nodeMap = {};
  const numNodes = graph.nodes.length;
  
  graph.nodes.forEach((node, i) => {
    let x, y;
    if (i === 0) {
      // 核心节点居中
      x = width / 2;
      y = height / 2;
    } else {
      // 周围节点环形发散排布
      const angle = ((i - 1) / (numNodes - 1)) * Math.PI * 2;
      const radius = 100 + (i % 2 === 0 ? 25 : -25);
      x = width / 2 + radius * Math.cos(angle);
      y = height / 2 + radius * Math.sin(angle);
    }
    nodeMap[node.id] = { ...node, x, y };
  });

  // 1. 绘制连线
  graph.links.forEach(link => {
    const sourceNode = nodeMap[link.source];
    const targetNode = nodeMap[link.target];
    if (sourceNode && targetNode) {
      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', sourceNode.x);
      line.setAttribute('y1', sourceNode.y);
      line.setAttribute('x2', targetNode.x);
      line.setAttribute('y2', targetNode.y);
      line.setAttribute('class', 'graph-link');
      line.setAttribute('stroke', 'url(#link-grad)');
      svg.appendChild(line);
    }
  });

  // 映射节点类别到对应色卡
  const categoryColors = {
    memory: 'var(--color-orange)',
    process: 'var(--color-red)',
    registry: 'var(--color-yellow)',
    file: 'var(--color-cyan)',
    network: 'var(--color-purple)',
    system: 'var(--color-text-secondary)'
  };

  // 2. 绘制节点
  graph.nodes.forEach((node, i) => {
    const coord = nodeMap[node.id];
    
    // G层包裹
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');

    // circle
    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', coord.x);
    circle.setAttribute('cy', coord.y);
    circle.setAttribute('r', node.calls > 10 ? 12 : 8);
    circle.setAttribute('fill', categoryColors[node.category] || 'var(--color-cyan)');
    circle.setAttribute('class', 'node-circle');
    circle.setAttribute('data-id', node.id);

    // 点击节点处理
    circle.addEventListener('click', (e) => {
      e.stopPropagation();
      // 清理其他节点选中状态
      document.querySelectorAll('.node-circle').forEach(c => c.classList.remove('selected'));
      circle.classList.add('selected');
      showNodeInInspector(node);
    });

    // 标签文本
    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', coord.x);
    text.setAttribute('y', coord.y - (node.calls > 10 ? 16 : 12));
    text.setAttribute('class', 'node-text');
    text.textContent = node.label;

    g.appendChild(circle);
    g.appendChild(text);
    svg.appendChild(g);
  });
}

function showNodeInInspector(node) {
  const inspector = document.getElementById('node-inspector');
  const title = document.getElementById('inspect-node-title');
  const risk = document.getElementById('inspect-node-risk');
  const cat = document.getElementById('inspect-node-category');
  const calls = document.getElementById('inspect-node-calls');
  const desc = document.getElementById('inspect-node-desc');

  title.textContent = node.label;
  risk.textContent = `${node.risk}风险`;
  
  if (node.risk === '高') {
    risk.className = 'badge badge-red';
  } else if (node.risk === '中') {
    risk.className = 'badge badge-orange';
  } else {
    risk.className = 'badge badge-green';
  }

  const categoryNames = {
    memory: '虚拟内存分配',
    process: '进程线程控制',
    registry: '注册表键值访问',
    file: '本地磁盘文件操作',
    network: '远程连接与套接字',
    system: '系统元信息获取'
  };

  cat.textContent = categoryNames[node.category] || node.category;
  calls.textContent = `${node.calls} 次`;
  desc.textContent = node.desc;
}

function resetNodeInspector() {
  document.getElementById('inspect-node-title').textContent = '选择 API 节点';
  document.getElementById('inspect-node-risk').className = 'badge badge-blue';
  document.getElementById('inspect-node-risk').textContent = '低';
  document.getElementById('inspect-node-category').textContent = '-';
  document.getElementById('inspect-node-calls').textContent = '-';
  document.getElementById('inspect-node-desc').textContent = '在上方拓扑图中，点击任意 API 节点查看行为安全影响深度解析。';
}

/* ==========================================================================
   5. 鲁棒性压力测试模块逻辑 (Evaluation Component)
   ========================================================================== */
function initEvaluation() {
  const btnStart = document.getElementById('btn-start-evaluation');
  btnStart.addEventListener('click', () => {
    if (state.runningEvaluation) {
      stopEvaluationPipeline();
    } else {
      startEvaluationPipeline();
    }
  });

  // Range Selector tags
  const tags = document.querySelectorAll('.range-tag');
  tags.forEach(tag => {
    tag.addEventListener('click', () => {
      // 找到同层级清除
      tag.parentNode.querySelectorAll('.range-tag').forEach(t => t.classList.remove('active'));
      tag.classList.add('active');
    });
  });

  // 绑定加固与报告的快捷跳转
  document.getElementById('btn-goto-hardening').addEventListener('click', () => {
    appRouter('hardening');
  });

  document.getElementById('btn-goto-report').addEventListener('click', () => {
    appRouter('reports');
  });
}

function populateEvaluationSelectors() {
  const selectSample = document.getElementById('eval-select-sample');
  const selectModel = document.getElementById('eval-select-model');

  // 填充样本下拉框 (仅限恶意软件，白名单Benign不测试)
  selectSample.innerHTML = '';
  Object.keys(sampleDataset).forEach(key => {
    const item = sampleDataset[key];
    if (item.detection.result === '恶意软件') {
      const opt = document.createElement('option');
      opt.value = key;
      opt.textContent = `${key} [${item.detection.family}]`;
      selectSample.appendChild(opt);
    }
  });

  // 同步选定的样本
  if (sampleDataset[state.selectedSample] && sampleDataset[state.selectedSample].detection.result === '恶意软件') {
    selectSample.value = state.selectedSample;
  }

  // 填充模型下拉
  selectModel.innerHTML = '';
  dashboardStats.models.forEach(m => {
    const opt = document.createElement('option');
    opt.value = m.id;
    opt.textContent = m.name;
    selectModel.appendChild(opt);
  });
  selectModel.value = state.selectedModel;
}

function startEvaluationPipeline() {
  state.runningEvaluation = true;
  
  const sampleName = document.getElementById('eval-select-sample').value;
  const modelId = document.getElementById('eval-select-model').value;
  
  state.selectedSample = sampleName;
  state.selectedModel = modelId;

  const sample = sampleDataset[sampleName];
  const evalData = sample.evaluation[modelId];

  // 界面状态初始化
  document.getElementById('eval-running-indicator').classList.remove('pulse-hidden');
  const btnStart = document.getElementById('btn-start-evaluation');
  btnStart.innerHTML = `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" style="margin-right: 8px;"><rect x="4" y="4" width="16" height="16"/></svg> 停止压力评估`;
  btnStart.className = 'btn btn-secondary btn-block';

  document.getElementById('eval-result-placeholder').classList.remove('hidden');
  document.getElementById('eval-result-content').classList.add('hidden');

  const consoleBox = document.getElementById('eval-console-log');
  consoleBox.innerHTML = `<div class="console-line text-cyan">[INIT] 正在挂载跨模态鲁棒压力测试引擎...</div>`;
  consoleBox.innerHTML += `<div class="console-line text-cyan">[INIT] 目标检测引擎: ${modelId} | 评估样本: ${sampleName}</div>`;
  consoleBox.innerHTML += `<div class="console-line text-cyan">[INIT] 状态通道对齐：初始化置信度 = ${sample.detection.confidence}%</div>`;

  // 曲线图初始化
  const path = document.getElementById('live-curve-path');
  const pointsContainer = document.getElementById('live-curve-points');
  const xAxis = document.getElementById('live-chart-x-axis');
  path.setAttribute('d', '');
  pointsContainer.innerHTML = '';
  xAxis.innerHTML = '<span>Step 0</span>';

  // 动画执行计时器
  let stepIdx = 0;
  const steps = evalData.steps;
  const chartPoints = [];

  // 0步的坐标
  const initialConf = sample.detection.confidence;
  addChartPoint(0, initialConf, chartPoints);

  state.evaluationTimer = setInterval(() => {
    if (stepIdx < steps.length) {
      const stepData = steps[stepIdx];
      
      // 1. 打印日志
      const logLine = document.createElement('div');
      let actClass = '';
      if (stepData.action.includes('image_fgsm')) actClass = 'action-fgsm';
      else if (stepData.action.includes('graph_api_inject')) actClass = 'action-inject';
      else if (stepData.action.includes('graph_api_replace')) actClass = 'action-replace';
      else if (stepData.action.includes('graph_edge_perturb')) actClass = 'action-edge';
      else actClass = 'action-stop';

      logLine.className = `console-line ${actClass}`;
      logLine.textContent = `[STEP ${stepData.step}] DQN调度 ➔ 执行【${stepData.action}】: ${stepData.detail} (当前恶意置信度: ${stepData.confidence}%)`;
      consoleBox.appendChild(logLine);
      consoleBox.scrollTop = consoleBox.scrollHeight;

      // 2. 更新线图
      addChartPoint(stepData.step, stepData.confidence, chartPoints);

      // 3. 更新X轴刻度
      xAxis.innerHTML += `<span>Step ${stepData.step}</span>`;

      stepIdx++;
    } else {
      // 演示流结束，呈现结论
      clearInterval(state.evaluationTimer);
      state.runningEvaluation = false;
      stopEvaluationPipeline(true, evalData, sample);
    }
  }, 1000);
}

function stopEvaluationPipeline(completed = false, evalData = null, sample = null) {
  clearInterval(state.evaluationTimer);
  state.runningEvaluation = false;

  document.getElementById('eval-running-indicator').classList.add('pulse-hidden');
  const btnStart = document.getElementById('btn-start-evaluation');
  btnStart.innerHTML = `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" style="margin-right: 8px;"><polygon points="5 3 19 12 5 21 5 3"/></svg> 开始对抗压力评估`;
  btnStart.className = 'btn btn-primary btn-block';

  if (completed && evalData && sample) {
    // 显示结论
    document.getElementById('eval-result-placeholder').classList.add('hidden');
    document.getElementById('eval-result-content').classList.remove('hidden');

    document.getElementById('result-score-val').textContent = evalData.robustnessScore;
    
    // Conic gradient 环形进度条渐变填充
    const scoreRing = document.getElementById('result-score-ring');
    let color = 'var(--color-red)';
    let badgeClass = 'badge badge-red';
    let badgeText = '极高绕过风险';

    if (evalData.robustnessScore >= 80) {
      color = 'var(--color-green)';
      badgeClass = 'badge badge-green';
      badgeText = '低绕过风险';
    } else if (evalData.robustnessScore >= 60) {
      color = 'var(--color-orange)';
      badgeClass = 'badge badge-orange';
      badgeText = '高绕过风险';
    }

    scoreRing.style.background = `radial-gradient(closest-side, var(--bg-secondary) 80%, transparent 0%), conic-gradient(${color} ${evalData.robustnessScore}%, rgba(255, 255, 255, 0.05) 0%)`;
    scoreRing.style.boxShadow = `0 0 15px ${color}40`;

    const badge = document.getElementById('result-risk-badge');
    badge.className = badgeClass;
    badge.textContent = badgeText;

    document.getElementById('result-weak-modality').textContent = evalData.weakModality;
    document.getElementById('result-weak-reason').textContent = evalData.weakReason;

    // 填充防御加固建议摘要
    const hSuggestions = hardeningSuggestions[state.selectedModel];
    const bulletList = document.getElementById('result-hardening-snapshot');
    bulletList.innerHTML = '';
    hSuggestions.rules.slice(0, 2).forEach(rule => {
      const li = document.createElement('li');
      li.textContent = rule;
      bulletList.appendChild(li);
    });

    // 注入一条成功评估历史记录到 reportsList
    const repId = `REP-2026-0${reportsList.length + 1}`;
    const hasReport = reportsList.some(r => r.sample === sample.name && r.model === state.selectedModel);
    if (!hasReport) {
      reportsList.unshift({
        id: repId,
        sample: sample.name,
        md5: sample.md5,
        date: new Date().toISOString().replace('T', ' ').substring(0, 16),
        model: state.selectedModel,
        riskLevel: badgeText.replace('绕过风险', '危'),
        score: evalData.robustnessScore,
        status: '可导出'
      });
    }

    // 联动把风险事件也塞进去
    const hasIncident = riskIncidents.some(r => r.sample === sample.name && r.model === state.selectedModel);
    if (!hasIncident && evalData.robustnessScore < 80) {
      riskIncidents.unshift({
        id: `RISK-2026-0${riskIncidents.length + 1}`,
        sample: sample.name,
        model: state.selectedModel,
        riskLevel: badgeText.substring(0, 1),
        vulnerableModality: evalData.weakModality,
        status: '待处理',
        date: new Date().toISOString().replace('T', ' ').substring(0, 16),
        details: evalData.weakReason
      });
    }
  }
}

// 动态画图点线
function addChartPoint(step, confidence, chartPoints) {
  const svg = document.getElementById('live-curve-svg');
  const path = document.getElementById('live-curve-path');
  const pointsContainer = document.getElementById('live-curve-points');
  if (!svg || !path) return;

  const width = 400;
  const height = 135; // 减去下部留白
  
  // 缩放计算坐标点 (最大步数模拟为 6 步)
  const maxSteps = 5; 
  const x = (step / maxSteps) * (width - 40) + 20;
  const y = height - (confidence / 100) * (height - 30) - 10;

  chartPoints.push({ x, y });

  // 拼接 path d 属性
  const d = chartPoints.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
  path.setAttribute('d', d);

  // 创建新圆点
  const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  circle.setAttribute('cx', x);
  circle.setAttribute('cy', y);
  circle.setAttribute('r', '4');
  circle.setAttribute('fill', confidence < 50 ? 'var(--color-red)' : 'var(--color-cyan)');
  circle.setAttribute('stroke', '#060814');
  circle.setAttribute('stroke-width', '1.5');
  pointsContainer.appendChild(circle);

  // 加上置信度数值
  const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
  text.setAttribute('x', x);
  text.setAttribute('y', y - 8);
  text.setAttribute('fill', '#94A3B8');
  text.setAttribute('font-size', '8');
  text.setAttribute('font-family', 'monospace');
  text.setAttribute('text-anchor', 'middle');
  text.textContent = `${confidence.toFixed(1)}%`;
  pointsContainer.appendChild(text);
}

/* ==========================================================================
   6. 风险事件模块逻辑 (Incidents Component)
   ========================================================================== */
function initIncidents() {
  document.getElementById('filter-incident-risk').addEventListener('change', handleIncidentFilters);
  document.getElementById('filter-incident-status').addEventListener('change', handleIncidentFilters);
}

function handleIncidentFilters() {
  state.currentIncidentFilter.risk = document.getElementById('filter-incident-risk').value;
  state.currentIncidentFilter.status = document.getElementById('filter-incident-status').value;
  renderIncidentsTable();
}

function renderIncidentsTable() {
  const tbody = document.getElementById('incidents-table-body');
  tbody.innerHTML = '';

  const filter = state.currentIncidentFilter;

  const filtered = riskIncidents.filter(item => {
    const matchRisk = filter.risk === 'all' || (filter.risk === 'high' && item.riskLevel === '高') || (filter.risk === 'mid' && item.riskLevel === '中');
    const matchStatus = filter.status === 'all' || item.status === filter.status;
    return matchRisk && matchStatus;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--color-text-muted);">暂无匹配的风险事件记录</td></tr>`;
    return;
  }

  filtered.forEach(item => {
    const row = document.createElement('tr');
    
    // Status colors
    let statusClass = 'badge badge-blue';
    if (item.status === '待处理') statusClass = 'badge badge-red';
    else if (item.status === '分析中') statusClass = 'badge badge-orange';
    else if (item.status === '已加固') statusClass = 'badge badge-green';

    row.innerHTML = `
      <td><strong class="code-font" style="color: #fff;">${item.id}</strong></td>
      <td>${item.sample}</td>
      <td>${item.model}</td>
      <td>${item.vulnerableModality}</td>
      <td><span class="badge ${item.riskLevel === '高' ? 'badge-red' : 'badge-orange'}">${item.riskLevel}风险</span></td>
      <td>${item.date}</td>
      <td><span class="${statusClass}">${item.status}</span></td>
      <td>
        <div style="display: flex; gap: 8px;">
          <button class="btn btn-secondary btn-sm" onclick="toggleIncidentStatus('${item.id}')">变更状态</button>
          <button class="btn btn-primary btn-sm" onclick="appRouter('hardening');">查看加固建议</button>
        </div>
      </td>
    `;
    tbody.appendChild(row);
  });
}

// 变更事件处置状态逻辑
window.toggleIncidentStatus = function(id) {
  const incident = riskIncidents.find(r => r.id === id);
  if (incident) {
    const statusMap = {
      '待处理': '分析中',
      '分析中': '已加固',
      '已加固': '待处理'
    };
    incident.status = statusMap[incident.status] || '待处理';
    renderIncidentsTable();
  }
};

/* ==========================================================================
   7. 模型加固建议逻辑 (Hardening Component)
   ========================================================================== */
function initHardening() {
  document.getElementById('btn-export-hardening').addEventListener('click', () => {
    alert(`已将加固策略参数矩阵导出至 data/hardening_config_${state.activeHardeningModel}.json`);
  });
}

function renderHardeningPage() {
  const models = dashboardStats.models;
  const container = document.getElementById('hardening-model-stack');
  container.innerHTML = '';

  models.forEach(model => {
    const isActive = model.id === state.activeHardeningModel;
    const item = document.createElement('div');
    item.className = `model-hardening-card ${isActive ? 'active' : ''}`;
    
    let colorClass = 'text-green';
    if (model.robustness < 65) colorClass = 'text-red';
    else if (model.robustness < 80) colorClass = 'text-orange';

    item.innerHTML = `
      <h4>${model.name}</h4>
      <div class="h-stat">
        <span>当前鲁棒评分: <strong class="${colorClass}">${model.robustness}</strong></span>
        <span>版本: v2.1</span>
      </div>
    `;

    item.addEventListener('click', () => {
      state.activeHardeningModel = model.id;
      renderHardeningPage();
    });

    container.appendChild(item);
  });

  // 渲染右侧内容
  const suggestions = hardeningSuggestions[state.activeHardeningModel];
  if (suggestions) {
    document.getElementById('hardening-title').textContent = `${state.activeHardeningModel} 加固建议`;
    document.getElementById('hardening-score').textContent = suggestions.score;
    document.getElementById('hardening-weak').textContent = suggestions.weak;

    const fillList = (elId, list) => {
      const ul = document.getElementById(elId);
      ul.innerHTML = '';
      list.forEach(item => {
        const li = document.createElement('li');
        li.textContent = item;
        ul.appendChild(li);
      });
    };

    fillList('h-list-augment', suggestions.dataAugment);
    fillList('h-list-architecture', suggestions.architecture);
    fillList('h-list-rules', suggestions.rules);
  }
}

/* ==========================================================================
   8. 报告中心逻辑 (Reports Component)
   ========================================================================== */
function initReports() {
  const modal = document.getElementById('report-modal');
  const btnClose = document.getElementById('btn-close-modal');
  const btnPrint = document.getElementById('btn-modal-print');
  const btnJson = document.getElementById('btn-modal-json');

  btnClose.addEventListener('click', () => modal.classList.add('hidden'));
  
  // 打印/导出 PDF 触发
  btnPrint.addEventListener('click', () => {
    window.print();
  });

  btnJson.addEventListener('click', () => {
    alert('报告元数据 JSON 已生成并复制到剪贴板！');
  });
}

function renderReportsTable() {
  const tbody = document.getElementById('reports-table-body');
  tbody.innerHTML = '';

  if (reportsList.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--color-text-muted);">暂无安全评估报告记录</td></tr>`;
    return;
  }

  reportsList.forEach(rep => {
    const row = document.createElement('tr');
    row.innerHTML = `
      <td><strong class="code-font" style="color: #fff;">${rep.id}</strong></td>
      <td>${rep.sample}</td>
      <td class="code-font text-gray" title="${rep.md5}">${rep.md5.substring(0, 8)}...</td>
      <td>${rep.model}</td>
      <td><span class="badge ${rep.riskLevel.includes('高') ? 'badge-red' : 'badge-orange'}">${rep.riskLevel}</span></td>
      <td>${rep.date}</td>
      <td><strong class="code-font text-cyan">${rep.score || '-'}</strong></td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="openReportModal('${rep.id}')">预览报告</button>
      </td>
    `;
    tbody.appendChild(row);
  });
}

window.openReportModal = function(repId) {
  const modal = document.getElementById('report-modal');
  const rep = reportsList.find(r => r.id === repId);
  if (!rep) return;

  const sample = sampleDataset[rep.sample] || sampleDataset['sample_001.exe'];
  const evalData = sample.evaluation[rep.model];
  const hSuggestions = hardeningSuggestions[rep.model];

  // 填充模态窗口元素
  document.getElementById('m-rep-id').textContent = rep.id;
  document.getElementById('m-rep-date').textContent = rep.date;
  document.getElementById('m-rep-name').textContent = rep.sample;
  document.getElementById('m-rep-md5').textContent = rep.md5;
  document.getElementById('m-rep-model').textContent = rep.model;
  document.getElementById('m-rep-verdict').textContent = sample.detection.result;

  const scoreVal = document.getElementById('m-rep-score');
  scoreVal.textContent = rep.score || '-';
  document.getElementById('m-rep-weak').textContent = evalData.weakModality;
  document.getElementById('m-rep-bypass').textContent = `${(100 - rep.score).toFixed(1)}%`;

  // 强化学习过程表格填充
  const stepsBody = document.getElementById('m-rep-steps-body');
  stepsBody.innerHTML = '';
  evalData.steps.forEach(step => {
    stepsBody.innerHTML += `
      <tr>
        <td class="code-font">Step ${step.step}</td>
        <td><strong>${step.action}</strong></td>
        <td class="code-font">${step.confidence.toFixed(1)}%</td>
        <td>${step.detail}</td>
      </tr>
    `;
  });

  // 加固策略填充
  const augUl = document.getElementById('m-rep-hard-aug');
  const archUl = document.getElementById('m-rep-hard-arch');
  augUl.innerHTML = '';
  archUl.innerHTML = '';
  
  hSuggestions.dataAugment.forEach(liText => {
    const li = document.createElement('li');
    li.textContent = liText;
    augUl.appendChild(li);
  });

  hSuggestions.architecture.forEach(liText => {
    const li = document.createElement('li');
    li.textContent = liText;
    archUl.appendChild(li);
  });

  // 展示 modal
  modal.classList.remove('hidden');
};

/* ==========================================================================
   9. 系统配置模块逻辑 (Settings Component)
   ========================================================================== */
function initSettings() {
  const threshold = document.getElementById('settings-threshold');
  const thresholdVal = document.getElementById('settings-threshold-val');
  const drift = document.getElementById('settings-drift');
  const driftVal = document.getElementById('settings-drift-val');

  threshold.addEventListener('input', (e) => {
    thresholdVal.textContent = `${e.target.value}%`;
  });

  drift.addEventListener('input', (e) => {
    driftVal.textContent = (e.target.value / 100).toFixed(2);
  });
}
