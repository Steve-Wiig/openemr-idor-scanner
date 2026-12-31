<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormSpanEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormSpanController extends Controller
{
    public $form;
    function helper()
    {
        $tpl = "}";
        return $tpl;
    }
    function default_action_process()
    {
        $this->form = new FormSpanEntity($_POST['id']);
        parent::populate_object($this->form);
        $this->form->persist();
    }
}

$c = new C_FormSpanController();
echo $c->default_action_process();

