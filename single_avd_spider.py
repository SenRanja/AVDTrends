# encoding=utf-8
import pprint

import requests as rq
import json
from collections import defaultdict
from bs4 import BeautifulSoup
from loguru_log import log_debug, log_data


def singleCveHrefSpider(avd_url, session):
    """使用avd编号，匹配单个漏洞详情页的数据

    Args:
        avd_url(str): avd漏洞的链接地址
        session(requests.Session): 用于网络IO的session
    Returns:
        res(dict): 返回无键默认None的字典,\n
'subject' = {str} 'Linux Kernel 权限提升漏洞(CVE-2023-0386)'\n
'cve_id' = {str} 'CVE-2023-0386'\n
'utilization' = {str} 'POC 已公开'\n
'patch' = {str} '官方补丁'\n
'diclosed_time' = {str} '2023-05-07'\n
'vul_des' = {str} '在 Linux 内核中发现了一个缺陷，在 Linux 内核的 OverlayFS 子系统中发现了未经授权访问具有功能的 setuid 文件的执行，即用户如何将一个有能力的文件从一个 nosuid 挂载复制到另一个挂载中。 这个 uid 映射错误允许本地用户升级他们在系统上的权限。'\n
'advice' = {str} '目前主流Linux发行版已经发布安全补丁，受漏洞影响的用户可根据实际业务场景、确认在不影响业务的情况下进行内核安全更新升级进行漏洞修复。'\n
'aliyun_score' = {str} '7.3'\n
'attack_path' = {str} '本地'\n
'attack_complexity' = {str} '容易'\n
'permission' = {str} '无需权限'\n
'affect_scope' = {str} '越权影响'\n
'exp_maturity' = {str} 'POC 已公开'\n
'data_confidentiality' = {str} '数据泄露'\n
'data_integrity' = {str} '无影响'\n
'server_hazard' = {str} '服务器失陷'\n
'quantity_of_whole_network' = {str} 'N/A'\n
'vul_severity' = {str} '高危'\n
'references' = {str} '["https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id...", "https://security.netapp.com/advisory/ntap-20230420-0004/", "https://www.debian.org/security/2023/dsa-5402"]'\n
'affect_app' = {str} '[{"type": "系统", "company": "debian_10", "production": "linux", "version": ["", "Up to(including)4.19.249-2"]}, {"type": "系统", "company": "debian_11", "production": "linux", "version": ["", "Up to(including)5.10.158-2"]}, {"type": "系统", "company": "linux",\n
'cwe_id_vul_type' = {str} '[["CWE-282", "属主管理不恰当"], ["NVD-CWE-Other", ""]]'\n
'avd'
'created_time'
"""
    response_dict = defaultdict(lambda: None)

    res = session.get(avd_url)
    soup = BeautifulSoup(res.text, 'html.parser')

    # 匹配分两部分
    # 可以规则、由selector 直接匹配选择的部分，如下直接写在 selector_paths 中通过循环匹配
    # 不规则部分则单独匹配
    selector_paths = {
        'subject': "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div:nth-child(1) > h5 > span.header__title__text",
        'cve_id': "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div.d-flex.flex-lg-nowrap.flex-wrap.justify-content-start.pt-2.col-lg-9.col-sm-12.px-0 > div:nth-child(1) > div > div",
        'utilization': "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div.d-flex.flex-lg-nowrap.flex-wrap.justify-content-start.pt-2.col-lg-9.col-sm-12.px-0 > div:nth-child(2) > div > div",
        'patch': "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div.d-flex.flex-lg-nowrap.flex-wrap.justify-content-start.pt-2.col-lg-9.col-sm-12.px-0 > div:nth-child(3) > div > div",
        'diclosed_time': "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div.d-flex.flex-lg-nowrap.flex-wrap.justify-content-start.pt-2.col-lg-9.col-sm-12.px-0 > div:nth-child(4) > div > div",
        'vul_des': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div:nth-child(2) > div",
        'advice': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div:nth-child(4)",
        'aliyun_score': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > header > div.cvss-breakdown__score.cvss-breakdown__score--high",
        'attack_path': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(1) > div.cvss-breakdown__desc",
        'attack_complexity': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(2) > div.cvss-breakdown__desc",
        'permission': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(3) > div.cvss-breakdown__desc",
        'affect_scope': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(4) > div.cvss-breakdown__desc",
        'exp_maturity': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(5) > div.cvss-breakdown__desc",
        'data_confidentiality': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(7) > div.cvss-breakdown__desc",
        'data_integrity': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(8) > div.cvss-breakdown__desc",
        'server_hazard': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(9) > div.cvss-breakdown__desc",
        'quantity_of_whole_network': "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(1) > div > div > ul > li:nth-child(10) > div.cvss-breakdown__desc",
    }

    for k in selector_paths.keys():
        target_type = k
        selector_path = selector_paths[k]

        try:
            div = soup.select_one(selector_path)
            target = div.get_text(strip=True)
            response_dict[target_type] = target
        except Exception as err:
            log_data.error("Match failed: "+ target_type + " " + str(err))

    # 不规则部分：单独匹配
    # 漏洞严重性 vul_severity
    try:
        vul_severity_critical_selector_path = "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div:nth-child(1) > h5 > span.badge.badge-danger"
        vul_severity_high_selector_path = "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div:nth-child(1) > h5 > span.badge.btn-warning"
        vul_severity_medium_selector_path = "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div:nth-child(1) > h5 > span.badge.btn-primary"
        vul_severity_low_selector_path = "body > div.px-lg-5.px-3.py-lg-3.pt-4.bg-white > div.row.pt-3 > div.col-sm-8 > div:nth-child(1) > h5 > span.badge.badge-success"

        if soup.select_one(vul_severity_critical_selector_path) != None:
            vul_severity = soup.select_one(vul_severity_critical_selector_path).getText(strip=True)
        elif soup.select_one(vul_severity_high_selector_path) != None:
            vul_severity = soup.select_one(vul_severity_high_selector_path).getText(strip=True)
        elif soup.select_one(vul_severity_medium_selector_path) != None:
            vul_severity = soup.select_one(vul_severity_medium_selector_path).getText(strip=True)
        elif soup.select_one(vul_severity_low_selector_path) != None:
            vul_severity = soup.select_one(vul_severity_low_selector_path).getText(strip=True)
        else:
            vul_severity = "无"
        response_dict['vul_severity'] = vul_severity
    except Exception as err:
        log_data.error("Match failed: " + 'vul_severity' + " " + str(err))

    # 参考链接 references
    try:
        references_list = []
        references_table_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div.text-detail.pb-3.pt-2.reference > table > tbody"
        references_table_div = soup.select_one(references_table_selector_path)
        if references_table_div != None:
            references_div = references_table_div.findAll('td', {'nowrap': 'nowrap'})
            for single_reference_div in references_div:
                single_reference = single_reference_div.get_text(strip=True)
                references_list.append(single_reference)
        references_str = json.dumps(references_list, ensure_ascii=False)
        response_dict['references'] = references_str
    except Exception as err:
        log_data.error("Match failed: " + 'references' + " " + str(err))

    # 受影响软件情况 affect_app
    try:
        affect_app_list = []
        affect_app_tbody_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div.pb-4.pt-3.table-responsive > table > tbody"
        # 匹配到 tbody
        affect_apps_tbody_div = soup.select_one(affect_app_tbody_selector_path)
        if affect_apps_tbody_div != None:
            # 匹配 tr
            affect_apps_trs_div = affect_apps_tbody_div.findAll('tr')
            # 遍历tr
            for affect_apps_tr_div in affect_apps_trs_div:
                affect_apps_tds_div = affect_apps_tr_div.findAll('td')
                # 获取该tr的列数
                tds_len = len(affect_apps_tds_div)
                # 如果是5列或6列则匹配数据
                # 5列或6列的区别，就是”影响面“是不是区分为上限下限两个字段，还是一个字段写的
                if tds_len in (5,6):
                    single_affect_app_row = dict()
                    single_affect_app_row["type"] = affect_apps_tds_div[0].get_text(strip=True)
                    single_affect_app_row["company"] = affect_apps_tds_div[1].get_text(strip=True)
                    single_affect_app_row["production"] = affect_apps_tds_div[2].get_text(strip=True)
                    single_affect_app_row["version"] = affect_apps_tds_div[3].get_text(strip=True)
                    if tds_len == 5:
                        single_affect_app_row["version"] = affect_apps_tds_div[4].get_text(strip=True)
                    elif tds_len == 6:
                        down_version = affect_apps_tds_div[4].get_text(strip=True)
                        up_version = affect_apps_tds_div[5].get_text(strip=True)
                        single_affect_app_row["version"] = [down_version, up_version]
                    affect_app_list.append(single_affect_app_row)
        affect_app_str = json.dumps(affect_app_list, ensure_ascii=False)
        response_dict['affect_app'] = affect_app_str
    except Exception as err:
        log_data.error("Match failed: " + 'affect_app' + " " + str(err))

    # 'cwe_id_vul_type': "",
    try:
        cwe_id_vul_type_list = []
        cwe_id_vul_type_table_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(2) > div > div > table > tbody"

        cwe_id_vul_type_table_div = soup.select_one(cwe_id_vul_type_table_selector_path)
        if cwe_id_vul_type_table_div != None:
            cwe_id_vul_type_trs_div = cwe_id_vul_type_table_div.findAll('tr')
            for cwe_id_vul_type_tr_div in cwe_id_vul_type_trs_div:
                cwe_id_vul_type_tds_div = cwe_id_vul_type_tr_div.findAll('td')
                if len(cwe_id_vul_type_tds_div) == 2:
                    cwe_id = cwe_id_vul_type_tds_div[0].get_text(strip=True)
                    cwe_id_vul_type = cwe_id_vul_type_tds_div[1].get_text(strip=True)
                    cwe_id_vul_type_list.append([cwe_id, cwe_id_vul_type])
        cwe_id_vul_type_str = json.dumps(cwe_id_vul_type_list, ensure_ascii=False)
        response_dict['cwe_id_vul_type'] = cwe_id_vul_type_str
    except Exception as err:
        log_data.error("Match failed: " + 'references' + " " + str(err))

    # finally ret
    return response_dict

if __name__ == "__main__":
    headers = {
        'tfstk': 'cTDNB7MIOdpNuoivyJ2qzA0CAYKOZmoim9r7secOFkSDCSNGiX_YxrU0YosFo5f..',
        'l': 'fBEaybyVLRJXmzx2BOfwPurza77OSIRAguPzaNbMi9fPOrfX5x6CW1ZmA-YWC3GVFsH9R3PZC7jvBeYBq7NSnxvO8cGJV3Mmnjvdvmf..',
        'acw_tc': '0bca31c216842301295401006e4488e2bd3bd6bcbf81649d7f294f4378681a',
        'aliyun_choice': 'CN',
        't': '24e0aa8ff253ad772806aad0468a7e66',
        'currentRegionId': 'cn-hangzhou',
        'isg': 'BIiIa6eTeMgwW5Ji_CmXtncwWfaaMew7-cb0MEI51IP2HSiH6kG8yx6dkfVtLaQT',
        'login_aliyunid_pk': '1828611656958633',
        'cna': 'tAA7G/mQ5WcCAd9HRpJaaiQa',
    }
    session = rq.Session()
    session.timeout = 50
    session.headers = headers
    session.verify = False
    session.proxies = {
        'https': 'socks5h://127.0.0.1:6666',
        'http': 'socks5h://127.0.0.1:6666'
    }
    singleCveHrefSpider("https://avd.aliyun.com/detail?id=AVD-2023-0386", session)