
# 当作情报热度爬去CVE漏洞库数据，已弃用
# create table `cve_trends`.`avdTrends` (
# `id` INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
# `vul_des` TEXT,
# `advice` TEXT,
# `reference` varchar(400),
# `cwe` varchar(100),
# `avd` varchar(30) UNIQUE NOT NULL,
# `cve_id` varchar(30),
# `created_time` DATE
# );


# AVD的高危漏洞库
create table `cve_trends`.`avd_high_risk` (
`id` INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
`avd_id` varchar(20) UNIQUE COMMENT 'AVD id',

`vul_severity` varchar(10) COMMENT '漏洞严重程度：高危、严重',
`subject` varchar(300) COMMENT '漏洞标题',
`cve_id` varchar(40) COMMENT 'CVE编号',
`utilization` varchar(40) COMMENT '利用情况',
`patch` varchar(40) COMMENT '补丁情况',
`diclosed_time` DATE COMMENT '披露时间',
`vul_des` TEXT COMMENT '漏洞描述',
`advice` TEXT COMMENT '解决建议',
`references` TEXT COMMENT '参考链接',
`affect_app` TEXT COMMENT '受影响软件情况,json格式存储',
`aliyun_score` varchar(10) COMMENT '阿里云评分',
`attack_path` varchar(20) COMMENT '攻击路径',
`attack_complexity` varchar(20) COMMENT '攻击复杂度',
`permission` varchar(20) COMMENT '权限要求',
`affect_scope` varchar(20) COMMENT '影响范围',
`exp_maturity` varchar(30) COMMENT 'EXP成熟度',
`data_confidentiality` varchar(30) COMMENT '数据保密性',
`data_integrity` varchar(30) COMMENT '数据完整性',
`server_hazard` varchar(30) COMMENT '服务器危害',
`quantity_of_whole_network` varchar(30) COMMENT '全网数量',
`cwe_id_vul_type` TEXT COMMENT 'cwe和cwe漏洞类型描述',

`update_time` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '创建、更改时间'
);

# AVD的非CVE漏洞库
create table `cve_trends`.`avd_nonvd` (
`id` INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
`avd_id` varchar(20) UNIQUE COMMENT 'AVD id',

`vul_severity` varchar(10) COMMENT '漏洞严重程度：高危、严重',
`subject` varchar(300) COMMENT '漏洞标题',
`cve_id` varchar(40) COMMENT 'CVE编号',
`utilization` varchar(40) COMMENT '利用情况',
`patch` varchar(40) COMMENT '补丁情况',
`diclosed_time` DATE COMMENT '披露时间',
`vul_des` TEXT COMMENT '漏洞描述',
`advice` TEXT COMMENT '解决建议',
`references` TEXT COMMENT '参考链接',
`affect_app` TEXT COMMENT '受影响软件情况,json格式存储',
`aliyun_score` varchar(10) COMMENT '阿里云评分',
`attack_path` varchar(20) COMMENT '攻击路径',
`attack_complexity` varchar(20) COMMENT '攻击复杂度',
`permission` varchar(20) COMMENT '权限要求',
`affect_scope` varchar(20) COMMENT '影响范围',
`exp_maturity` varchar(30) COMMENT 'EXP成熟度',
`data_confidentiality` varchar(30) COMMENT '数据保密性',
`data_integrity` varchar(30) COMMENT '数据完整性',
`server_hazard` varchar(30) COMMENT '服务器危害',
`quantity_of_whole_network` varchar(30) COMMENT '全网数量',
`cwe_id_vul_type` TEXT COMMENT 'cwe和cwe漏洞类型描述',

`update_time` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '创建、更改时间'
);
