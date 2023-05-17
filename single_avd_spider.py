# encoding=utf-8

from collections import defaultdict
from bs4 import BeautifulSoup

def singleCveHrefSpider(avd_url, session):
    response_dict = defaultdict(lambda: None)

    res = session.get(avd_url)
    soup = BeautifulSoup(res.text, 'html.parser')

    vul_description_css_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div:nth-child(2) > div"
    advice_css_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div:nth-child(4)"
    references_css_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-8 > div.py-4.pl-4.pr-4.px-2.bg-white.rounded.shadow-sm > div.text-detail.pb-3.pt-2.reference > table > tbody"
    cwes_css_selector_path = "body > div.px-lg-5.px-2.bg-light > div > div.col-sm-4 > div > div:nth-child(2) > div > div > table > tbody"

    try:
        vul_des_div = soup.select_one(vul_description_css_selector_path)
        vul_des = vul_des_div.get_text(strip=True)
        response_dict['vul_des'] = vul_des
        # print("漏洞描述", vul_des)
    except Exception as err:
        print("漏洞描述匹配失败，错误："+str(err))

    try:
        advice_div = soup.select_one(advice_css_selector_path)
        advice = advice_div.get_text(strip=True)
        response_dict['advice'] = advice
        # print("解决建议", advice)
    except Exception as err:
        print("解决建议匹配失败，错误："+str(err))

    try:
        references = []
        references_div = soup.select_one(references_css_selector_path)
        trs = references_div.findAll('tr')
        for single_reference_link in trs:
            single_link = single_reference_link.find('td', {'nowrap': 'nowrap'}).find('a').get('href')
            references.append(single_link)
        reference_str = ';'.join(references)
        response_dict['reference'] = reference_str
        # print("参考链接", reference_str)
    except Exception as err:
        print("参考链接匹配失败，错误："+str(err))

    try:
        cwes = []
        cwes_div = soup.select_one(cwes_css_selector_path)
        trs = cwes_div.findAll('tr')
        for single_cwe in trs:
            single_cwe_tr = single_cwe.findAll('td')
            single_cwe_id = single_cwe_tr[0].getText(strip=True)
            single_cwe_des = single_cwe_tr[1].getText(strip=True)
            cwes.append(single_cwe_id+" "+single_cwe_des)
        cwe_str = ';'.join(cwes)
        response_dict['cwe'] = cwe_str
        # print("CWE ID", cwe_str)
    except Exception as err:
        print("CWE ID匹配失败，错误："+str(err))

    return response_dict