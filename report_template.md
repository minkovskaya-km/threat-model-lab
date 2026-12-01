# Отчёт pytm: {tm.name}

## Описание системы
&nbsp;

{tm.description}

&nbsp;

{tm.assumptions:if:

|Допущения|
|-----------|
{tm.assumptions:repeat:|{{item}}| 
}

&nbsp;
&nbsp;
&nbsp;
}


## Диаграмма потоков данных (DFD, уровень 0)

![DFD](docs/dfd_report.png)

&nbsp;

## Потоки данных
&nbsp;

Название|Откуда|Куда|Данные|Протокол|Порт
|:----:|:----:|:---:|:----:|:--------:|:----:|
{dataflows:repeat:|{{item.name}}|{{item.source.name}}|{{item.sink.name}}|{{item.data}}|{{item.protocol}}|{{item.dstPort}}|
}

## Словарь данных
&nbsp;

Название|Описание|Классификация
|:----:|:--------:|:----:|
{data:repeat:|{{item.name}}|{{item.description}}|{{item.classification.name}}|
}

&nbsp;

## Потенциальные угрозы

&nbsp;
&nbsp;

{findings:repeat:
<details>
  <summary>{{item.threat_id}} – {{item.description}}</summary>
  <h6>Элемент модели</h6>
  <p>{{item.target}}</p>
  <h6>Критичность</h6>
  <p>{{item.severity}}</p>
  <h6>Пример</h6>
  <p>{{item.example}}</p>
  <h6>Меры защиты</h6>
  <p>{{item.mitigations}}</p>
  <h6>Ссылки</h6>
  <p>{{item.references}}</p>
  &nbsp;
</details>
}
