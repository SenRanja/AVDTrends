
## overview

AVD网址：`https://avd.aliyun.com/`

漏洞库中被打标类型如下：
 * 高危漏洞 `high-risk/list`
 * CVE漏洞库 `nvd/list`
 * 非CVE漏洞库 `nonvd/list`

数据关系：**CVE漏洞库**和**非CVE漏洞库**更新最快，滞后1天左右。官方追求第一时间，可能今天会发布昨天不打标的漏洞数据，过几天再评估和打标。

**高危漏洞**是AVD平台筛选上面两者后挑选出的漏洞列表，会滞后两天左右。

##### 需求

不爬`CVE漏洞库`，没有意义。

爬`高危漏洞库`（官方已打标）和`非CVE漏洞库`（非CVE数据，有待研究的价值）。

## 爬虫

##### 

围绕情报热度的CVE trends的、每天要运行的爬虫：

`python3 avd_spider.py -t high-risk -p 44 -s 2000-01-18 > ./high_all_run.log 2>&1`

`python3 avd_spider.py -t nonvd -p 2841 -s 2000-01-18 > ./nonvd_all_run.log 2>&1`

`python3 avd_spider.py -t nonvd -p 367,2840 -s 2000-01-18 > ./nonvd_all_run.log 2>&1`

定时任务

`35 8 * * * cd /home/blingsec/AVD-spider;/home/blingsec/crontab/avd_daily.sh > /home/blingsec/crontab/avd.log 2>&1; /usr/bin/python3 /home/blingsec/mail.py -s shenyanjian@blingsec.cn,gaopeng@blingsec.cn -c avd_update -sub avd_update -in /home/blingsec/crontab/avd.log`

## 表单设计

漏洞状态：CVE EXP PoC 武器化

比对几个典型数据：

```
严重-CVE
https://avd.aliyun.com/detail?id=AVD-2023-27482
高危-CVE
https://avd.aliyun.com/detail?id=AVD-2021-23972
高危-非CVE
https://avd.aliyun.com/detail?id=AVD-2021-883384
严重-非CVE
https://avd.aliyun.com/detail?id=AVD-2019-19976
高危-非CVE-无受影响软件的情况
https://avd.aliyun.com/detail?id=AVD-2023-1666529
多cwe 多受影响软件 多参考链接
https://avd.aliyun.com/detail?id=AVD-2020-5902
```

字段

```sql
漏洞状态：
  - CVE
  - EXP
  - PoC
  - 武器化
严重程度：高危、严重
漏洞标题：xxx
CVE编号：
利用情况：
补丁情况：
披露时间：
漏洞描述：
解决建议：
参考链接：
受影响软件情况：长队列字段应用 
    如 应用--php--php: [7.1.0, 7.1.33] || 应用--php--php: [7.2.0, 7.2.24] || 应用--php--php: [7.3.0, 7.3.11]
阿里云评分：
攻击路径：
攻击复杂度：
权限要求：
影响范围：
EXP成熟度：
补丁情况：
数据保密性：
数据完整性：
服务器危害：
全网数量：
CWE-ID:
漏洞类型：
    如打标 CWE-74  未定义 
阿里云安全产品覆盖情况：
  - 云安全中心
  - WAF
  - 云防火墙
```






