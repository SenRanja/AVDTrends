# encoding=utf-8

import time
import requests as rq
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from bs4 import BeautifulSoup
import re
from datetime import datetime, timedelta
from configparser import ConfigParser
import argparse
# import schedule

from single_avd_spider import singleCveHrefSpider
# 日志记录
from loguru_log import log_debug, log_data

import pymysql
from dbutils.pooled_db import PooledDB
import urllib3
from urllib3.exceptions import InsecureRequestWarning
urllib3.disable_warnings(InsecureRequestWarning)
# 关闭 Insecure 这种报错

config = ConfigParser()
config.read('config.ini', encoding='UTF-8')

# 数据库配置
mysql_host=config['mysql']['host']
mysql_user=config['mysql']['user']
mysql_passwd=config['mysql']['passwd']
mysql_port=int(config['mysql']['port'])
mysql_db=config['mysql']['db']
mysql_table_avd_high_risk=config['mysql']['table_high_risk']
mysql_table_nonvd=config['mysql']['table_nonvd']

# 代理配置
http_proxy=config['proxy']['http']
https_proxy=config['proxy']['https']

mysql_pool = PooledDB(
    pymysql, 50, host=mysql_host, user=mysql_user, passwd=mysql_passwd, port=mysql_port, db=mysql_db, maxconnections=None,blocking=True
)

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

AVD_reg = re.compile(r"AVD-\d+-\d+")
STOP_FLAG = False

def insertAVD(item_data, vul_type):
    '''返回False为不存在，返回True为存在'''
    # log_data.success("数据库接受数据"+str(tweet_item)+str(cves)+str(time))
    global mysql_pool
    global mysql_db
    if vul_type=="high-risk":
        global mysql_table_avd_high_risk
        tableName = mysql_table_avd_high_risk
    elif vul_type=="nonvd":
        global mysql_table_nonvd
        tableName = mysql_table_nonvd
    try:
        conn = mysql_pool.connection()
        with conn.cursor() as cur:
            sql = "replace into `{DB_NAME}`.`{TABLE_NAME}` " \
                  "(" \
                  "`avd_id`, `vul_severity`, `subject`, `cve_id`, " \
                  "`utilization`, `patch`, `diclosed_time`, `vul_des`," \
                  "`advice`, `references`, `affect_app`, `aliyun_score`," \
                  "`attack_path`, `attack_complexity`, `permission`, `affect_scope`," \
                  "`exp_maturity`, `data_confidentiality`, `data_integrity`, `server_hazard`," \
                  "`quantity_of_whole_network`, `cwe_id_vul_type`" \
                  ") values " \
                  "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);".format(DB_NAME=mysql_db, TABLE_NAME=tableName)
            data = (
                item_data['avd'], item_data['vul_severity'], item_data['subject'], item_data['cve_id'],
                item_data['utilization'], item_data['patch'], item_data['diclosed_time'], item_data['vul_des'],
                item_data['advice'], item_data['references'], item_data['affect_app'], item_data['aliyun_score'],
                item_data['attack_path'], item_data['attack_complexity'], item_data['permission'], item_data['affect_scope'],
                item_data['exp_maturity'], item_data['data_confidentiality'], item_data['data_integrity'], item_data['server_hazard'],
                item_data['quantity_of_whole_network'], item_data['cwe_id_vul_type'],
            )
            cur.execute(
                sql, data
            )
        cur.close()
        conn.commit()
    except Exception as err:
        log_debug.error("[!] Err: 插入数据出现错误。"+str(err))
    finally:
        conn.close()

def timeCompare(time1, time2):
    """用于比较两个类似'2023-05-17'的时间戳字符串看谁更早。time1如果比time2更早或同天的话，返回True；否则返回False

    Args:
        time1 (str):传入类似'2023-05-17'的时间字符串
        time2 (str):传入类似'2023-05-17'的时间字符串
    Return:
        res (bool):
        """
    datetime1 = datetime.strptime(time1, '%Y-%m-%d')
    datetime2 = datetime.strptime(time2, '%Y-%m-%d')
    if datetime1 <= datetime2:
        return True
    else:
        return False


def avdSpider(vul_type="high-risk", page=(1, 30), stop_time=None):
    """爬虫主要函数，用来先爬取每页，然后提取单个漏洞介绍详情爬取数据。

    Args:
        vul_type (str): 'nonvd'（爬非CVE库）或'high-risk'（爬高危漏洞库）
        page(int): 默认最大爬多少页，默认30页
        stop_time (str): 爬到某个截止时间的参数，如传入'2023-05-17'
    Returns:
        None
        """
    global STOP_FLAG

    session = rq.Session()
    session.timeout = 50
    session.headers = headers
    session.verify = False
    session.timeout = 20
    session.proxies = {
        'https': https_proxy,
        'http': http_proxy
                }
    retries = Retry(
                    total=10,  # 最大重试次数
                    backoff_factor=3,  # 指数退避因子，当设置为0.1时，表示在第n次重试之前等待"2^n * backoff_factor"秒
                    status_forcelist=[500, 502, 503, 504],
                    raise_on_status=False,
                    connect=5,
                    read=5,
                    )
    adapter = HTTPAdapter(max_retries=retries)
    session.mount('http://', adapter)
    session.mount('https://', adapter)

    # 非CVE漏洞库路径：https://avd.aliyun.com/nonvd/list
    # 高危漏洞库数据：https://avd.aliyun.com/high-risk/list
    base_url = "https://avd.aliyun.com/"
    page_url = base_url + vul_type + "/list?page={PAGE_NUMBER}"
    # 每页固定30个漏洞，这个数字不要改，是固定的
    vulNumberPerPage = 30

    # 如果检测到stop_time是None，就默认爬到昨天,
    # 如果检测到stop_time非None，设置截止时间为此
    # 格式化今天的字符串，例如 '2023-05-17'
    if stop_time == None:
        now = datetime.now()
        yesterday = now - timedelta(days=1)
        stop_time = yesterday.strftime('%Y-%m-%d')

    try:
        # 发送请求获取第N页，爬取多少页
        for PAGE_NUMBER in range(page[0], page[1]):
            # 网络IO 访问获取漏洞页
            res = session.get(page_url.format(PAGE_NUMBER=PAGE_NUMBER))
            soup = BeautifulSoup(res.text, 'html.parser')
            href_css_selector_base_path = "body > main > div > div > div.my-3.px-3.pt-2.bg-white.rounded.shadow-sm.table-responsive > table > tbody > tr:nth-child({NUMBER})"
            if STOP_FLAG != False:
                break

            # 每页的30个AVD漏洞链接地址
            # 从每页中匹配漏洞情报，此步骤问询每个单个的漏洞详情
            for number in range(1, vulNumberPerPage+1):
                avd_href = href_css_selector_base_path.format(NUMBER=str(number))
                single_div = soup.select_one(avd_href)
                # 如果可能找到最后一页，这页不够30个，就停止运行
                if single_div == None:
                    STOP_FLAG = True
                    break

                # 这句代码会获得两个div，第一个div输出cve编号，第二个div输出披露时间
                divs = single_div.findAll('td', {'nowrap': "nowrap"})
                # 输出cve
                # cve_id = divs[0].getText(strip=True)
                # print(cve_id)
                # 输出时间
                published_time = divs[2].getText(strip=True)
                if published_time!="":
                    # 如果时间早过或者等于 stop_time 就停止运行
                    if timeCompare(published_time, stop_time):
                        STOP_FLAG = True
                        break

                # print(published_time)
                # 输出具体AVD漏洞地址
                avd_link = single_div.find('a').get("href")
                avd_reg_res = AVD_reg.search(avd_link)
                if avd_reg_res != None:
                    AVD_id = avd_reg_res.group()
                avd_url = base_url + avd_link

                res_data = singleCveHrefSpider(avd_url, session)
                res_data['avd'] = AVD_id
                # res_data['cve_id'] = cve_id
                res_data['created_time'] = published_time
                print(res_data, flush=True)
                insertAVD(res_data, vul_type)
    except Exception as err:
        log_debug.error(str(err))


# schedule.every().day.at("00:40").do(avdSpider)
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", "--vul_type", help="'nonvd'（爬非CVE库）或 'high-risk'（爬高危漏洞库）", choices=["high-risk", "nonvd"])
    parser.add_argument("-p", "--page", help="最多爬多少页，建议30\n也可以写爬第几页到第几页，如 '367,2840'")
    parser.add_argument("-ps", "--page_segment", help="")
    parser.add_argument("-s", "--stop_time", help="如'2023-05-18'")
    args = parser.parse_args()
    if ',' not in args.page:
        page = (1, int(args.page)+1)
    else:
        start_page = int(args.page.split(',')[0])
        end_page = int(args.page.split(',')[1])
        page = (start_page, end_page+1)
    avdSpider(vul_type=args.vul_type, page=page, stop_time=args.stop_time)
    # while True:
    #     schedule.run_pending()
    #     time.sleep(1)