import time

import requests as rq
from bs4 import BeautifulSoup
import re
from datetime import datetime, timedelta
from configparser import ConfigParser
import schedule

from single_avd_spider import singleCveHrefSpider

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
mysql_table=config['mysql']['table']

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

def insertAVD(item_data):
    '''返回False为不存在，返回True为存在'''
    # log_data.success("数据库接受数据"+str(tweet_item)+str(cves)+str(time))
    global mysql_pool
    global mysql_db
    global mysql_table
    try:
        conn = mysql_pool.connection()
        with conn.cursor() as cur:
            sql = "replace into `{DB_NAME}`.`{TABLE_NAME}` (`vul_des`, `advice`, `reference`, `cwe`, `avd`, `cve_id`, `created_time`) values (%s, %s, %s, %s, %s, %s, %s);".format(DB_NAME=mysql_db, TABLE_NAME=mysql_table)
            data = (
                item_data['vul_des'],
                item_data['advice'],
                item_data['reference'],
                item_data['cwe'],
                item_data['avd'],
                item_data['cve_id'],
                item_data['created_time'],
            )
            cur.execute(
                sql, data
            )
        cur.close()
        conn.commit()
    except Exception as err:
        print("[!] Err: 插入数据出现错误。"+str(err))
    finally:
        conn.close()

def avdSpider():
    global STOP_FLAG

    session = rq.Session()
    session.timeout = 50
    session.headers = headers
    session.verify = False
    session.proxies = {
        'https': https_proxy,
        'http': http_proxy
                      }
    base_url = "https://avd.aliyun.com/"
    page_url = base_url + "nvd/list?page={PAGE_NUMBER}"
    vulNumberPerPage = 30

    # 格式化今天的字符串，例如 '2023-05-17'
    now = datetime.now()
    yesterday = now - timedelta(days=1)
    today_date_str = now.strftime('%Y-%m-%d')
    yesterday_date_str = yesterday.strftime('%Y-%m-%d')

    try:
        for PAGE_NUMBER in range(1,30):
            # 发送请求获取第N页
            res = session.get(page_url.format(PAGE_NUMBER=PAGE_NUMBER))
            soup = BeautifulSoup(res.text, 'html.parser')
            href_css_selector_base_path = "body > main > div > div > div.my-3.px-3.pt-2.bg-white.rounded.shadow-sm.table-responsive > table > tbody > tr:nth-child({NUMBER})"
            if STOP_FLAG != False:
                break

            # 从每页中匹配漏洞情报
            for number in range(1, vulNumberPerPage+1):
                avd_href = href_css_selector_base_path.format(NUMBER=str(number))
                single_div = soup.select_one(avd_href)
                # 这句代码会获得两个div，第一个div输出cve编号，第二个div输出披露时间
                divs = single_div.findAll('td', {'nowrap': "nowrap"})
                # 输出cve
                cve_id = divs[0].getText(strip=True)
                # print(cve_id)
                # 输出时间
                published_time = divs[2].getText(strip=True)
                if not (published_time == yesterday_date_str or published_time==today_date_str):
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
                res_data['cve_id'] = cve_id
                res_data['created_time'] = published_time
                print(res_data, flush=True)
                insertAVD(res_data)
    except Exception as err:
        print(str(err))


schedule.every().day.at("00:40").do(avdSpider)
if __name__ == '__main__':
    avdSpider()
    while True:
        schedule.run_pending()
        time.sleep(1)