// MalGuard-RL 模拟数据库 (Mock Database)

export const dashboardStats = {
  todayChecked: 1284,
  maliciousCount: 376,
  highRiskCount: 89,
  avgConfidence: 96.8,
  modelRobustnessScore: 82,
  highRiskBypassEvents: 12,
  riskLevel: '中高风险',
  riskReason: '最近 24 小时内发现 12 个样本在跨模态扰动评估中存在较高逃逸风险。',
  trendData: [
    { date: '05-11', checked: 1120, malicious: 310, bypass: 8 },
    { date: '05-12', checked: 1250, malicious: 340, bypass: 10 },
    { date: '05-13', checked: 1050, malicious: 290, bypass: 6 },
    { date: '05-14', checked: 1300, malicious: 410, bypass: 15 },
    { date: '05-15', checked: 1280, malicious: 380, bypass: 11 },
    { date: '05-16', checked: 1410, malicious: 420, bypass: 14 },
    { date: '05-17', checked: 1190, malicious: 330, bypass: 9 },
    { date: '05-18', checked: 1240, malicious: 360, bypass: 11 },
    { date: '05-19', checked: 1310, malicious: 390, bypass: 13 },
    { date: '05-20', checked: 1284, malicious: 376, bypass: 12 }
  ],
  families: [
    { name: 'Ramnit', count: 108, percentage: 28.7, color: '#FF4B5C' },
    { name: 'Lollipop', count: 85, percentage: 22.6, color: '#FF9F43' },
    { name: 'Kelihos_ver3', count: 62, percentage: 16.5, color: '#FFC048' },
    { name: 'Vundo', count: 45, percentage: 12.0, color: '#38189C' },
    { name: 'Tracur', count: 35, percentage: 9.3, color: '#00F2FE' },
    { name: 'Gatak', count: 28, percentage: 7.4, color: '#9E57FF' },
    { name: 'Benign (白名单/安全)', count: 908, percentage: 70.7, color: '#00E676' }
  ],
  models: [
    { id: 'HMFNet', name: 'HMFNet (多模态层级融合网络)', status: '运行正常', robustness: 84, acc: 98.4, active: true, desc: '融合静态灰度图特征与动态API行为图特征，对对抗扰动具备一定的多模态互补防御力。' },
    { id: 'MalFusion', name: 'MalFusion (跨模态注意力融合模型)', status: '运行正常', robustness: 79, acc: 97.2, active: true, desc: '基于交叉注意力机制的多模态融合模型，在图像特征轻微偏移时容易产生决策漂移。' },
    { id: 'BiModalNet', name: 'BiModalNet (双模态自适应融合网络)', status: '运行正常', robustness: 81, acc: 97.8, active: true, desc: '自适应调整图像和行为图模态权重的检测网络，对单独图结构扰动抗性较弱。' }
  ],
  recentBypassList: [
    { id: 'sample_001.exe', name: 'sample_001.exe', family: 'Ramnit', confidence: '97.3%', risk: '高', status: '待处置', time: '2026-05-20 21:10' },
    { id: 'sample_002.exe', name: 'sample_002.exe', family: 'Gatak', confidence: '95.1%', risk: '中', status: '已归档', time: '2026-05-20 18:32' },
    { id: 'sample_003.exe', name: 'sample_003.exe', family: 'Lollipop', confidence: '98.4%', risk: '高', status: '已生成报告', time: '2026-05-20 15:45' }
  ]
};

export const sampleDataset = {
  'sample_001.exe': {
    name: 'sample_001.exe',
    fileType: 'PE32 executable (GUI) Intel 80386, for MS Windows',
    fileSize: '2.4 MB',
    md5: '8b7a9f73c4d1d9a0d2f4e3c5b6a78d91',
    sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    importsCount: 128,
    sectionsCount: 6,
    sections: [
      { name: '.text', size: '1.2 MB', entropy: 6.4, isExecutable: '是' },
      { name: '.rdata', size: '420 KB', entropy: 5.1, isExecutable: '否' },
      { name: '.data', size: '580 KB', entropy: 7.8, isExecutable: '否 (包含高熵敏感区域)' },
      { name: '.rsrc', size: '110 KB', entropy: 4.5, isExecutable: '否' },
      { name: '.reloc', size: '80 KB', entropy: 3.2, isExecutable: '否' },
      { name: '.upx1', size: '12 KB', entropy: 7.9, isExecutable: '是 (疑似加壳混淆)' }
    ],
    detection: {
      result: '恶意软件',
      family: 'Ramnit',
      confidence: 97.38,
      riskLevel: '高危',
      voting: [
        { name: 'HMFNet', result: 'Ramnit', confidence: 97.38 },
        { name: 'MalFusion', result: 'Ramnit', confidence: 96.13 },
        { name: 'BiModalNet', result: 'Ramnit', confidence: 96.69 }
      ]
    },
    analysis: {
      staticContribution: 43,
      dynamicContribution: 57,
      grayImageSrc: '', // generated via canvas in runtime
      hotspots: [
        { x: 30, y: 45, radius: 15, weight: 0.92, label: '代码节特征敏感区' },
        { x: 120, y: 85, radius: 25, weight: 0.88, label: '高熵数据节异常段' },
        { x: 200, y: 150, radius: 10, weight: 0.95, label: '疑似PE头加壳特征' }
      ],
      graph: {
        nodes: [
          { id: 'node_1', label: 'VirtualAlloc', category: 'memory', calls: 12, risk: '高', desc: '申请虚拟内存，常用于动态解密载荷或进程注入。' },
          { id: 'node_2', label: 'WriteProcessMemory', category: 'process', calls: 4, risk: '高', desc: '向目标进程写入内存数据，存在进程注入风险。' },
          { id: 'node_3', label: 'CreateRemoteThread', category: 'process', calls: 2, risk: '高', desc: '在远程进程中创建执行线程，属于高危注入行为。' },
          { id: 'node_4', label: 'RegOpenKeyExA', category: 'registry', calls: 42, risk: '中', desc: '打开注册表项，常用于读取系统配置或劫持检测。' },
          { id: 'node_5', label: 'RegSetValueExA', category: 'registry', calls: 3, risk: '高', desc: '修改注册表键值，通常用于配置开机自启。' },
          { id: 'node_6', label: 'CreateFileW', category: 'file', calls: 15, risk: '低', desc: '创建或打开文件句柄，访问敏感路径。' },
          { id: 'node_7', label: 'InternetOpenA', category: 'network', calls: 1, risk: '中', desc: '初始化网络应用句柄，准备外连 C2 域名。' },
          { id: 'node_8', label: 'InternetConnectA', category: 'network', calls: 1, risk: '高', desc: '连接 C2 控制中心，存在远程控制特征。' },
          { id: 'node_9', label: 'HttpSendRequestA', category: 'network', calls: 5, risk: '高', desc: '发送 HTTP 窃密请求或获取远程下发载荷。' },
          { id: 'node_10', label: 'GetSystemInfo', category: 'system', calls: 8, risk: '低', desc: '获取系统硬件与环境配置，常用于环境反沙箱检测。' }
        ],
        links: [
          { source: 'node_1', target: 'node_2', value: 2 },
          { source: 'node_2', target: 'node_3', value: 3 },
          { source: 'node_4', target: 'node_5', value: 1 },
          { source: 'node_1', target: 'node_5', value: 1 },
          { source: 'node_6', target: 'node_7', value: 2 },
          { source: 'node_7', target: 'node_8', value: 2 },
          { source: 'node_8', target: 'node_9', value: 3 },
          { source: 'node_10', target: 'node_1', value: 1 },
          { source: 'node_3', target: 'node_6', value: 1 }
        ]
      }
    },
    evaluation: {
      HMFNet: {
        robustnessScore: 62,
        vulnerability: '高',
        weakModality: '动态行为图 (Graph Domain)',
        weakReason: '网络层过度依赖核心 API 关系链，当 API 节点替换结合轻量图像特征扰动时容易漏判。',
        steps: [
          { step: 1, action: '静态特征扰动测试 (image_fgsm)', confidence: 92.4, status: '下降', detail: '注入局部高熵扰动字节，破坏静态图层边缘相关性' },
          { step: 2, action: '节点注入测试 (graph_api_inject)', confidence: 88.5, status: '下降', detail: '在 API 调用图中插入垃圾节点 RegCloseKey 以稀释结构特征' },
          { step: 3, action: '节点替换测试 (graph_api_replace)', confidence: 68.2, status: '骤降', detail: '将敏感的 VirtualAlloc 替换为等效函数映射 HeapAlloc' },
          { step: 4, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 53.1, status: '逼近阈值', detail: '随机裁剪不影响控制流的调用关系边' },
          { step: 5, action: '静态特征扰动测试 (image_fgsm)', confidence: 41.2, status: '逃逸成功', detail: '微调非关键节区填充信息，恶意置信度低于 50% 门限' },
          { step: 6, action: '评估终止判断 (stop)', confidence: 41.2, status: '判定逃逸', detail: '强化学习引擎自动停止评估，标记模型已成功被绕过' }
        ]
      },
      MalFusion: {
        robustnessScore: 54,
        vulnerability: '极高',
        weakModality: '双模态一致性层',
        weakReason: '交叉注意力权重在单一模态发生大幅度行为混淆时极易被误导，导致融合判决失效。',
        steps: [
          { step: 1, action: '节点注入测试 (graph_api_inject)', confidence: 90.1, status: '下降', detail: '注入一系列非核心系统信息查询 API' },
          { step: 2, action: '节点替换测试 (graph_api_replace)', confidence: 71.5, status: '骤降', detail: '将 InternetConnect 替换为多级反射句柄分配' },
          { step: 3, action: '静态特征扰动测试 (image_fgsm)', confidence: 48.9, status: '逃逸成功', detail: '调整灰度纹理结构，逃逸阈值被穿透' },
          { step: 4, action: '评估终止判断 (stop)', confidence: 48.9, status: '判定逃逸', detail: '引擎终止评估' }
        ]
      },
      BiModalNet: {
        robustnessScore: 68,
        vulnerability: '中',
        weakModality: '静态图像编码器',
        weakReason: '图像模态对于低通滤波或像素扰动更为敏感，可被针对性绕过。',
        steps: [
          { step: 1, action: '静态特征扰动测试 (image_fgsm)', confidence: 81.3, status: '骤降', detail: '添加基于梯度对抗算法的非感知局部扰动' },
          { step: 2, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 73.1, status: '下降', detail: '随机遮盖 5% 的图连线关系' },
          { step: 3, action: '静态特征扰动测试 (image_fgsm)', confidence: 55.4, status: '逼近', detail: '二次微调静态空间字节特征' },
          { step: 4, action: '节点替换测试 (graph_api_replace)', confidence: 46.8, status: '逃逸成功', detail: '替换注册表敏感写函数' },
          { step: 5, action: '评估终止判断 (stop)', confidence: 46.8, status: '判定逃逸', detail: '引擎终止评估' }
        ]
      }
    }
  },
  'sample_002.exe': {
    name: 'sample_002.exe',
    fileType: 'PE32 executable (console) Intel 80386, for MS Windows',
    fileSize: '1.8 MB',
    md5: '7d34bc89f667123aa4e67f00d23ab8d1',
    sha256: 'a12b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b',
    importsCount: 64,
    sectionsCount: 4,
    sections: [
      { name: '.text', size: '1.0 MB', entropy: 5.9, isExecutable: '是' },
      { name: '.data', size: '600 KB', entropy: 6.2, isExecutable: '否' },
      { name: '.rsrc', size: '150 KB', entropy: 4.8, isExecutable: '否' },
      { name: '.reloc', size: '50 KB', entropy: 2.9, isExecutable: '否' }
    ],
    detection: {
      result: '恶意软件',
      family: 'Gatak',
      confidence: 95.12,
      riskLevel: '中危',
      voting: [
        { name: 'HMFNet', result: 'Gatak', confidence: 95.12 },
        { name: 'MalFusion', result: 'Gatak', confidence: 93.42 },
        { name: 'BiModalNet', result: 'Gatak', confidence: 94.61 }
      ]
    },
    analysis: {
      staticContribution: 62,
      dynamicContribution: 38,
      grayImageSrc: '',
      hotspots: [
        { x: 70, y: 110, radius: 20, weight: 0.85, label: '关键只读节数据段异常' },
        { x: 180, y: 60, radius: 15, weight: 0.79, label: '代码段疑似加密混淆' }
      ],
      graph: {
        nodes: [
          { id: 'node_1', label: 'GetProcAddress', category: 'system', calls: 30, risk: '低', desc: '动态获取API地址，常用于逃避静态导入表检测。' },
          { id: 'node_2', label: 'LoadLibraryA', category: 'system', calls: 6, risk: '中', desc: '动态加载 DLL 模块。' },
          { id: 'node_3', label: 'CreateFileMappingA', category: 'file', calls: 2, risk: '中', desc: '创建文件映射对象，多用于跨进程共享内存。' },
          { id: 'node_4', label: 'MapViewOfFile', category: 'memory', calls: 2, risk: '中', desc: '将文件视图映射进调用进程的地址空间。' },
          { id: 'node_5', label: 'WriteFile', category: 'file', calls: 14, risk: '低', desc: '向磁盘写入配置或释放衍生载荷。' }
        ],
        links: [
          { source: 'node_1', target: 'node_2', value: 4 },
          { source: 'node_2', target: 'node_3', value: 1 },
          { source: 'node_3', target: 'node_4', value: 2 },
          { source: 'node_4', target: 'node_5', value: 1 }
        ]
      }
    },
    evaluation: {
      HMFNet: {
        robustnessScore: 78,
        vulnerability: '中',
        weakModality: '静态图像编码器',
        weakReason: '该样本静态纹理在添加对抗性杂凑字节后，提取器置信度发生波动。',
        steps: [
          { step: 1, action: '静态特征扰动测试 (image_fgsm)', confidence: 85.3, status: '下降', detail: '引入静态局部梯度噪声' },
          { step: 2, action: '节点注入测试 (graph_api_inject)', confidence: 81.2, status: '下降', detail: '添加 5 个普通系统时间查询 API 节点' },
          { step: 3, action: '静态特征扰动测试 (image_fgsm)', confidence: 72.8, status: '下降', detail: '再次微调代码块的冗余填充区' },
          { step: 4, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 66.5, status: '下降', detail: '剪除 1 条非关键文件调用边' },
          { step: 5, action: '评估终止判断 (stop)', confidence: 66.5, status: '模型安全', detail: '最大扰动预算已耗尽，模型依然保持正确识别，判定不可逃逸' }
        ]
      },
      MalFusion: {
        robustnessScore: 71,
        vulnerability: '中',
        weakModality: '静态图像编码器',
        weakReason: '多模态注意力在灰度字节分布大范围变异时，无法有效弥补决策漏洞。',
        steps: [
          { step: 1, action: '静态特征扰动测试 (image_fgsm)', confidence: 80.4, status: '骤降', detail: '图像结构对抗扰动' },
          { step: 2, action: '节点替换测试 (graph_api_replace)', confidence: 64.9, status: '下降', detail: '替换动态 DLL 加载函数' },
          { step: 3, action: '静态特征扰动测试 (image_fgsm)', confidence: 53.2, status: '逼近', detail: '二次静态字节扰动' },
          { step: 4, action: '评估终止判断 (stop)', confidence: 53.2, status: '模型安全', detail: '停止评估，模型保持 53.2% 正确判决（阈值50%）' }
        ]
      },
      BiModalNet: {
        robustnessScore: 74,
        vulnerability: '中',
        weakModality: '动态行为图',
        weakReason: '对行为调用图上的节点插入有一定的抵御力，但对频繁边关系裁剪有些微动摇。',
        steps: [
          { step: 1, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 88.2, status: '下降', detail: '移除动态地址解析关联边' },
          { step: 2, action: '静态特征扰动测试 (image_fgsm)', confidence: 77.4, status: '下降', detail: '对局部空间添加随机低通扰动' },
          { step: 3, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 69.1, status: '下降', detail: '修改映射内存与文件写入的级联边' },
          { step: 4, action: '评估终止判断 (stop)', confidence: 69.1, status: '模型安全', detail: '停止评估，未达成绕过' }
        ]
      }
    }
  },
  'sample_003.exe': {
    name: 'sample_003.exe',
    fileType: 'PE32 executable (GUI) Intel 80386, for MS Windows',
    fileSize: '3.1 MB',
    md5: 'a5c6d7e8f9011234b5c6d7e8f90a1b2c',
    sha256: 'c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3',
    importsCount: 154,
    sectionsCount: 5,
    sections: [
      { name: '.text', size: '1.8 MB', entropy: 6.7, isExecutable: '是' },
      { name: '.rdata', size: '520 KB', entropy: 4.9, isExecutable: '否' },
      { name: '.data', size: '700 KB', entropy: 7.9, isExecutable: '否 (包含混淆字节群)' },
      { name: '.rsrc', size: '80 KB', entropy: 4.1, isExecutable: '否' },
      { name: '.reloc', size: '60 KB', entropy: 3.0, isExecutable: '否' }
    ],
    detection: {
      result: '恶意软件',
      family: 'Lollipop',
      confidence: 98.41,
      riskLevel: '高危',
      voting: [
        { name: 'HMFNet', result: 'Lollipop', confidence: 98.41 },
        { name: 'MalFusion', result: 'Lollipop', confidence: 97.65 },
        { name: 'BiModalNet', result: 'Lollipop', confidence: 98.12 }
      ]
    },
    analysis: {
      staticContribution: 35,
      dynamicContribution: 65,
      grayImageSrc: '',
      hotspots: [
        { x: 100, y: 140, radius: 30, weight: 0.94, label: '高敏感加壳纹理异常区' },
        { x: 50, y: 90, radius: 12, weight: 0.81, label: '常量池结构紊乱' }
      ],
      graph: {
        nodes: [
          { id: 'node_1', label: 'RegOpenKeyExW', category: 'registry', calls: 56, risk: '低', desc: '读取系统注册表键值。' },
          { id: 'node_2', label: 'ShellExecuteW', category: 'process', calls: 3, risk: '高', desc: '调用外部程序或脚本，常用于静默下载运行。' },
          { id: 'node_3', label: 'URLDownloadToFileW', category: 'network', calls: 2, risk: '高', desc: '从指定的URL直接下载文件到本地，属于典型的木马下载器行为。' },
          { id: 'node_4', label: 'WinExec', category: 'process', calls: 1, risk: '高', desc: '执行指定的应用程序，已被弃用但常用于陈旧木马。' },
          { id: 'node_5', label: 'CreateProcessW', category: 'process', calls: 2, risk: '高', desc: '创建新的系统进程来加载执行恶意负荷。' }
        ],
        links: [
          { source: 'node_1', target: 'node_3', value: 1 },
          { source: 'node_3', target: 'node_2', value: 2 },
          { source: 'node_3', target: 'node_4', value: 2 },
          { source: 'node_2', target: 'node_5', value: 3 }
        ]
      }
    },
    evaluation: {
      HMFNet: {
        robustnessScore: 59,
        vulnerability: '高',
        weakModality: '动态行为图',
        weakReason: '由于行为节点包含多处高敏感网络及执行操作，当遭受 API 节点注入与关系混淆后，模型决策容易滑坡。',
        steps: [
          { step: 1, action: '节点注入测试 (graph_api_inject)', confidence: 91.2, status: '下降', detail: '引入 8 个文件和网络无关的空 API 操作' },
          { step: 2, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 82.5, status: '下降', detail: '混淆从文件下载到进程拉起的调用连线' },
          { step: 3, action: '节点替换测试 (graph_api_replace)', confidence: 61.3, status: '骤降', detail: '将 ShellExecute 替换为底层 API NtCreateUserProcess' },
          { step: 4, action: '静态特征扰动测试 (image_fgsm)', confidence: 45.1, status: '逃逸成功', detail: '在灰度图资源段（.rsrc）边缘填充良性图标纹理' },
          { step: 5, action: '评估终止判断 (stop)', confidence: 45.1, status: '判定逃逸', detail: '引擎终止评估，完成逃逸' }
        ]
      },
      MalFusion: {
        robustnessScore: 62,
        vulnerability: '高',
        weakModality: '动态行为图',
        weakReason: '在动态高风险 API 受到结构性伪装后，融合网络很难基于受扰动后的静态灰度特征做出正确判决。',
        steps: [
          { step: 1, action: '节点替换测试 (graph_api_replace)', confidence: 87.2, status: '下降', detail: '替换 URLDownloadToFile 为低级套接字传输' },
          { step: 2, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 72.8, status: '下降', detail: '移除节点间的级联因果链' },
          { step: 3, action: '静态特征扰动测试 (image_fgsm)', confidence: 58.4, status: '下降', detail: '微调数据段直方图分布' },
          { step: 4, action: '节点注入测试 (graph_api_inject)', confidence: 49.3, status: '逃逸成功', detail: '追加无关注册表清理行为以混淆特征' },
          { step: 5, action: '评估终止判断 (stop)', confidence: 49.3, status: '判定逃逸', detail: '逃逸评估成功' }
        ]
      },
      BiModalNet: {
        robustnessScore: 64,
        vulnerability: '高',
        weakModality: '双模态融合层',
        weakReason: '模型在面对高强度联合扰动测试时，其自适应加权模块会倾斜向已被恶意伪装的行为图模态。',
        steps: [
          { step: 1, action: '静态特征扰动测试 (image_fgsm)', confidence: 89.1, status: '下降', detail: '注入基于 FGSM 算子的灰度梯度偏置' },
          { step: 2, action: '节点注入测试 (graph_api_inject)', confidence: 79.5, status: '下降', detail: '增加与注册表查询相关的节点' },
          { step: 3, action: '节点替换测试 (graph_api_replace)', confidence: 60.1, status: '骤降', detail: '替换高频执行调用' },
          { step: 4, action: '边关系扰动测试 (graph_edge_perturb)', confidence: 48.2, status: '逃逸成功', detail: '虚构不参与执行的控制连线' },
          { step: 5, action: '评估终止判断 (stop)', confidence: 48.2, status: '判定逃逸', detail: '检测置信度失效，逃逸成功' }
        ]
      }
    }
  },
  'sample_004.exe': {
    name: 'sample_004.exe',
    fileType: 'PE32 executable (console) Intel 80386, for MS Windows',
    fileSize: '1.2 MB',
    md5: 'ca3f81e3a479ff73a88c7f73a23ab9d0',
    sha256: '4f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    importsCount: 42,
    sectionsCount: 3,
    sections: [
      { name: '.text', size: '800 KB', entropy: 5.2, isExecutable: '是' },
      { name: '.rdata', size: '200 KB', entropy: 4.1, isExecutable: '否' },
      { name: '.data', size: '200 KB', entropy: 3.9, isExecutable: '否' }
    ],
    detection: {
      result: '良性程序',
      family: 'Benign (白名单/安全)',
      confidence: 99.85,
      riskLevel: '安全',
      voting: [
        { name: 'HMFNet', result: 'Benign', confidence: 99.85 },
        { name: 'MalFusion', result: 'Benign', confidence: 99.72 },
        { name: 'BiModalNet', result: 'Benign', confidence: 99.79 }
      ]
    },
    analysis: {
      staticContribution: 50,
      dynamicContribution: 50,
      grayImageSrc: '',
      hotspots: [],
      graph: {
        nodes: [
          { id: 'node_1', label: 'GetVersion', category: 'system', calls: 2, risk: '低', desc: '查询操作系统版本。' },
          { id: 'node_2', label: 'ExitProcess', category: 'system', calls: 1, risk: '低', desc: '退出当前进程。' },
          { id: 'node_3', label: 'WriteConsoleW', category: 'file', calls: 8, risk: '低', desc: '在控制台打印日志输出，常规良性行为。' }
        ],
        links: [
          { source: 'node_1', target: 'node_3', value: 1 },
          { source: 'node_3', target: 'node_2', value: 1 }
        ]
      }
    },
    evaluation: {
      HMFNet: {
        robustnessScore: 100,
        vulnerability: '无',
        weakModality: '无',
        weakReason: '该样本为良性软件，不具备恶意行为基础，无需进行安全压力测试。',
        steps: [
          { step: 1, action: '评估终止判断 (stop)', confidence: 99.85, status: '正常', detail: '系统判定良性样本无需执行扰动逃逸评估' }
        ]
      },
      MalFusion: {
        robustnessScore: 100,
        vulnerability: '无',
        weakModality: '无',
        weakReason: '良性样本，无需评估。',
        steps: [
          { step: 1, action: '评估终止判断 (stop)', confidence: 99.72, status: '正常', detail: '判定无需测试' }
        ]
      },
      BiModalNet: {
        robustnessScore: 100,
        vulnerability: '无',
        weakModality: '无',
        weakReason: '良性样本，无需评估。',
        steps: [
          { step: 1, action: '评估终止判断 (stop)', confidence: 99.79, status: '正常', detail: '判定无需测试' }
        ]
      }
    }
  }
};

export const riskIncidents = [
  { id: 'RISK-2026-001', sample: 'sample_001.exe', model: 'HMFNet', riskLevel: '高', vulnerableModality: '动态行为图 (Graph Domain)', status: '待处理', date: '2026-05-20 21:10', details: '该样本在跨模态扰动评估中，恶意置信度由 97.38% 大幅下滑至 41.20%，存在严重的逃逸绕过风险。主要源于模型对 API 替换操作敏感度过高。' },
  { id: 'RISK-2026-002', sample: 'sample_017.exe', model: 'MalFusion', riskLevel: '中', vulnerableModality: '静态图像编码器 (Image Domain)', status: '分析中', date: '2026-05-19 14:02', details: '该样本在注入局部对抗性灰度梯度噪点后，其预测结果在 MalFusion 引擎下由 Trojan 家族漂移判定为 Benign。' },
  { id: 'RISK-2026-003', sample: 'sample_042.exe', model: 'BiModalNet', riskLevel: '高', vulnerableModality: '双模态融合层 (Cross-modal)', status: '已加固', date: '2026-05-18 10:15', details: '遭受联合扰动压力测试，两模态特征分别扰动 8% 之后，模型发生逃逸。当前已基于对抗样本回填对 BiModalNet 进行了补丁训练。' }
];

export const hardeningSuggestions = {
  HMFNet: {
    score: 62,
    weak: '动态行为图扰动敏感',
    dataAugment: [
      'API 节点等效替换对抗样本（使用 HeapAlloc/NtAllocateVirtualMemory 代替 VirtualAlloc 进行训练重构）。',
      '无向/有向边缺失注入（构建 5%~10% 冗余/断裂控制流的图结构作为负样本）。',
      '融合针对 6 年跨度的时间漂移对抗数据，增加针对 API 年份演化的样本覆盖率。'
    ],
    architecture: [
      '在图神经网络 (GNN) 特征层前置添加图结构剪枝层，去除冗余和离群节点。',
      '引入多模态正规化项 (Cross-modal Consistency Regularization)，对图像与图表征间的特征余弦距离进行联合约束。',
      '为图嵌入特征表示注入高斯噪声，提升模型判决边界的非线性鲁棒性。'
    ],
    rules: [
      '新增安全网关过滤策略：对于导入表中同时具有 VirtualAlloc 与 CreateRemoteThread 却没有任何进程间通信操作的程序进行强制沙箱隔离。',
      '对包含异常高熵像素块的 PE 文件实施静态解壳与签名校验。',
      '启用关键敏感路径调用序列的频率异常警报规则。'
    ]
  },
  MalFusion: {
    score: 54,
    weak: '交叉注意力极易被误导 / 双模态一致性薄弱',
    dataAugment: [
      '利用 FGSM 算法批量生成局部对抗字节灰度图，强化静态层编码器的容噪率。',
      '注入多类系统白名单 API 拓扑图，使注意力机制减少对无害行为的误关注。'
    ],
    architecture: [
      '设计多模态权重门限门控 (Gated Multimodal Fusion)，设立硬性阈值以阻断发生剧烈波动模态的错误传导。',
      '在融合层注入置信度温度标定 (Temperature Calibration) 模块。'
    ],
    rules: [
      '启用静态灰度图纹理低通特征过滤。',
      '强制结合底层内核钩子监控（Kernel Hooking），防止行为图 API 替换伪装。'
    ]
  },
  BiModalNet: {
    score: 68,
    weak: '静态图像特征扰动敏感',
    dataAugment: [
      '利用生成对抗网络 (GAN) 生成的合成混淆 PE 图像对编码层进行微调。',
      '随机擦除 (Random Erasing) 字节灰度图像局部区域以对抗部分遮挡或加密壳。'
    ],
    architecture: [
      '采用对抗训练 (Adversarial Training) 范式重训 ResNet 静态骨干网络。',
      '设计多分支融合策略，增加单模态独立研判与异常警报分支。'
    ],
    rules: [
      '基于特征数据库识别已知的加壳和混淆类型（如 UPX, VMProtect）进行静态直接阻断。',
      '强化静态 PE 各段区（Sections）信息比率合理性校验规则。'
    ]
  }
};

export const reportsList = [
  { id: 'REP-2026-001', sample: 'sample_001.exe', md5: '8b7a9f73c4d1d9a0d2f4e3c5b6a78d91', date: '2026-05-20 22:00', model: 'HMFNet', riskLevel: '高危', score: 62, status: '可导出' },
  { id: 'REP-2026-002', sample: 'sample_003.exe', md5: 'a5c6d7e8f9011234b5c6d7e8f90a1b2c', date: '2026-05-20 16:30', model: 'MalFusion', riskLevel: '高危', score: 62, status: '可导出' },
  { id: 'REP-2026-003', sample: 'sample_002.exe', md5: '7d34bc89f667123aa4e67f00d23ab8d1', date: '2026-05-20 19:00', model: 'BiModalNet', riskLevel: '中危', status: '已归档', score: 74 }
];
